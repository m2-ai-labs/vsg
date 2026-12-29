// The same flaw found by the assistant's review and by one of VSG's own checks is shown once. Both stay in findings.json, because a
// retest, an acceptance and the next `vsg report` need each of them: the one that is not shown says which one stands for it (`sameAs`),
// and the one that is shown lists the other (`alsoFoundBy`).
import { evidenceStrength, unprovenSerious } from './gate.mjs';
import { severityRank } from './findings.mjs';

// What each check reports, in the review's words. A finding of another weakness class on the same line is a different problem with a
// different fix, so it stays on its own. Checks that are not listed (packages, general code rules, live tests) are never joined.
const SAME_KIND = {
  'stripe-client-price': ['client-trusted-value'],
  'stripe-webhook': ['missing-signature-verification'],
  'route-auth': ['missing-authentication'],
  'server-action-auth': ['missing-authentication'],
  'service-role-browser': ['secret-exposure'],
  'ai-key-browser': ['secret-exposure'],
  'secret-keys': ['secret-exposure'],
  'env-exposure': ['secret-exposure'],
  'wrangler-secrets': ['secret-exposure'],
  'supabase-static': ['insecure-database-policy', 'insecure-storage-policy'],
  'unsafe-html': ['unsafe-output', 'injection'],
  'ai-output-html': ['unsafe-output', 'unsafe-model-output-use'],
  'nosql-where': ['injection'],
  'xml-entities': ['injection'],
  'cors-credentials': ['insecure-configuration'],
  'public-cache-private': ['excessive-data-exposure'],
};

// Two reports about who can get at one database object describe one hole, whichever side they look from: the check sees that a view skips the
// rules of its table, the reviewer that anybody can write through it. The same change closes both. What a person may write into a row they
// own is another hole and stays apart, except for a view that skips the rules altogether.
const ABOUT_ACCESS = ['insecure-database-policy', 'insecure-storage-policy', 'missing-authentication', 'missing-ownership-check', 'cross-tenant-access', 'excessive-data-exposure'];
const THROUGH_A_VIEW = [...ABOUT_ACCESS, 'missing-role-check', 'mass-assignment', 'client-trusted-value'];
const objectOf = (id) => { const m = /^(table|view|bucket|function|policy):(.+)$/.exec(String(id ?? '')); return m ? { kind: m[1], name: (m[1] === 'policy' ? m[2].split('/')[0] : m[2]).replace(/^public\./, '').toLowerCase() } : null; };
/** The same table, view, bucket or function, however its id begins. */
function sameObject(own, review) {
  const mine = objectOf(own.subject);
  return !!mine && [review.item, ...(review.alsoAffects ?? []).map((x) => x.item)].some((id) => objectOf(id)?.name === mine.name);
}

/** "file:12" or "file:12-19", or a citation token "cite1:12-19:hash:file". */
const places = (review) => [
  ...[...(review.citations ?? []), ...(review.sameProblem ?? []).flatMap((x) => (x.where ?? []).map((w) => `cite1:${w.slice(w.lastIndexOf(':') + 1)}:x:${w.slice(0, w.lastIndexOf(':'))}`))].map((t) => { const [, range, , ...file] = String(t).split(':'); return { file: file.join(':'), range }; }),
  ...(review.alsoAffects ?? []).map((x) => { if (x.citation) { const [, range, , ...file] = String(x.citation).split(':'); return { file: file.join(':'), range }; } const at = String(x.where ?? '').lastIndexOf(':'); return { file: String(x.where ?? '').slice(0, at), range: String(x.where ?? '').slice(at + 1) }; }),
].map((p) => { const [start, end = start] = p.range?.split('-').map(Number) ?? []; return { file: p.file, start, end }; });

/** What a check that is not listed above is about, for the case that the reviewer itself says it is the same flaw. */
const ABOUT_CHECK = {
  'install-posture': ['insecure-configuration'], 'turnstile-server': ['missing-rate-limit', 'client-trusted-value', 'insecure-configuration'], 'agent-surface': ['insecure-configuration', 'secret-exposure', 'injection', 'prompt-injection'],
  'desktop-config': ['insecure-configuration'], 'mobile-config': ['insecure-configuration'], posture: ['insecure-configuration'], iac: ['insecure-configuration'],
  'secrets-tree': ['secret-exposure'], 'secrets-history': ['secret-exposure'], 'secrets-build': ['secret-exposure'],
};
const SIGN_IN = new Set(['route-auth', 'server-action-auth']);
/** Whether both speak of the same class of weakness. The same line can hold two flaws, and folding one into the other would hide it. */
function sameClass(own, weakness) {
  if (weakness === 'other') return true;
  if (own.check === 'supabase-static') return THROUGH_A_VIEW.includes(weakness);
  const known = SAME_KIND[own.check] ?? ABOUT_CHECK[own.check];
  if (SIGN_IN.has(own.check)) return known.includes(weakness) || [...ABOUT_ACCESS, 'missing-role-check'].includes(weakness);
  return !known || known.includes(weakness);
}

/** Same inventory item, or the line VSG points at is one the review cited. */
function samePlace(own, review) {
  const cited = places(review);
  const { file, line } = own.location ?? {};
  if (file && line && cited.some((c) => c.file === file && line >= c.start && line <= c.end)) return true;
  if (own.subject && own.subject === review.item) return true;
  const route = /^route:(.*)#([A-Z]+)$/.exec(own.subject ?? '');
  return !!route && String(review.item).startsWith(`route:${route[2]} `) && cited.some((c) => c.file === route[1]);
}

const isReview = (f) => f.evidenceType === 'assistant-review' && !!f.review;
const NEVER = new Set(['dependency-vuln', 'dependency-change', 'malicious-package', 'live', 'replay']);
/**
 * Whether a finding of the review and one of VSG's own are the same flaw. `review` holds item, weakness, citations and covers. The
 * reviewer may say so itself (`covers`); that counts when it is the same class of weakness and about the same object or the same file.
 */
export function isSameFlaw(own, review) {
  if (review.relatedTo === own.id || NEVER.has(own.category)) return false;
  const object = sameObject(own, review);
  if (review.covers?.includes(own.id) && sameClass(own, review.weakness) && (object || samePlace(own, review) || places(review).some((p) => p.file && p.file === own.location?.file))) return true;
  // a question to the owner about this place is not the hole the check reports, unless the reviewer says that it is
  if (review.about === 'question') return false;
  if ((SAME_KIND[own.check] ?? []).includes(review.weakness) && samePlace(own, review)) return true;
  if (own.check !== 'supabase-static' || !(object || samePlace(own, review))) return false;
  return (objectOf(own.subject)?.kind === 'view' ? THROUGH_A_VIEW : ABOUT_ACCESS).includes(review.weakness);
}
const sameFlaw = (own, told) => isSameFlaw(own, told.review);

// What the gate makes of it comes first, so that joining two never hides a must-fix or an unproven serious problem behind something
// that would not hold the result back. Then the rating, and then the stronger evidence.
const weight = (f) => (f.unverified === true ? -1 : f.blocking ? 2 : unprovenSerious(f) ? 1 : 0);
const better = (a, b) => weight(b) - weight(a) || severityRank(b.severity) - severityRank(a.severity) || evidenceStrength(a) - evidenceStrength(b);

const foundBy = (f) => ({
  id: f.id, check: f.check, title: f.title, where: f.location?.file ? `${f.location.file}${f.location.line ? `:${f.location.line}` : ''}` : '',
  ...(f.review?.id ? { assistantId: f.review.id } : {}),
  // said with it, so that joining the two does not lose that a test came out the other way
  ...(f.review?.reproduction === 'not-reproduced' ? { notShown: true } : {}),
});

/**
 * Marks the pairs, in place. Which rating and which repair VSG's own entry carries was settled before (agent/challenge.mjs, applySecondLook).
 * Run it again after anything that changes blocking or takes findings out. */
export function linkTwins(findings) {
  for (const f of findings) { delete f.sameAs; delete f.alsoFoundBy; delete f.provenTwin; delete f.said; }
  // an accepted finding is the owner's decision about that one record: it is left alone, and its twin is shown by itself
  const open = findings.filter((f) => f.status !== 'accepted');
  const told = open.filter(isReview).sort(better);
  for (const own of open.filter((f) => !isReview(f)).sort(better)) {
    const match = told.find((t) => !t.sameAs && sameFlaw(own, t));
    if (!match) continue;
    // once the readers corrected VSG's own rating, their entry describes the flaw better than the fixed text of the check
    const stays = better(match, own) <= 0 || (!!own.judged && weight(match) >= weight(own) && severityRank(match.severity) >= severityRank(own.severity));
    // a review finding that already stands for one of VSG's is not put under another: nothing is chained
    if (!stays && match.alsoFoundBy) continue;
    const [keep, gone] = stays ? [match, own] : [own, match];
    gone.sameAs = keep.id;
    keep.alsoFoundBy = [...(keep.alsoFoundBy ?? []), foundBy(gone)];
    // a test shows the flaw, whichever of the two entries is the one shown
    if (gone.review?.reproduction === 'reproduced') keep.provenTwin = true;
    // the check's entry stays only because the gate gives it more weight. The words are still those of the reader who knows the app
    if (isReview(gone)) keep.said = { title: gone.title, ...(gone.description ? { description: gone.description } : {}), ...(gone.impact ? { impact: gone.impact } : {}), ...(gone.review.attacker ? { attacker: gone.review.attacker } : {}) };
  }
  return findings;
}

/** The findings a result shows: one for each flaw, in the reviewer's words where there are any. */
export const shownOnce = (findings) => findings.filter((f) => !f.sameAs).map((f) => (f.said ? { ...f, ...f.said } : f));

/** A test VSG ran showed this flaw, on this entry or on the one it stands for. */
export const provenByTest = (f) => f.review?.reproduction === 'reproduced' || f.provenTwin === true;
