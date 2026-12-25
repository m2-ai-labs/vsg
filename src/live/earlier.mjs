// A retest only proves a fix when it looked at the same thing. The subject of a live finding does not name the site, the database or a
// query string, and hidden values are only numbered, so a later run must not turn "safe over there" into "fixed here".
import { readEarlierRun } from '../core/compare.mjs';
import { scrubUrl } from '../core/findings.mjs';

/**
 * What an earlier run (--compare) reported that this run cannot confirm: subjects whose address was not among `testedUrls`.
 * Returns { unconfirmed: Set of subjects, seen: Set of every subject that run examined with this check, leaked: Map }.
 */
export function earlierRun(ctx, checkId, testedUrls) {
  const unconfirmed = new Set();
  const seen = new Set();
  const leaked = new Map(); // subject -> titles of what was found there that let someone else read an account's data
  if (!ctx.flags?.compare) return { unconfirmed, seen, leaked };
  let previous;
  try { previous = readEarlierRun(ctx.flags.compare); } catch { return { unconfirmed, seen, leaked }; }
  for (const f of previous.findings) {
    if (f.check === checkId && f.subject && (f.sources ?? []).some((s) => /^live-(?:cross-account|anonymous)-read$/.test(s.ruleId))) leaked.set(f.subject, [...(leaked.get(f.subject) ?? []), String(f.title)]);
  }
  const tested = new Set([...testedUrls].map(scrubUrl));
  for (const f of previous.findings) {
    if (f.check === checkId && f.subject && f.location?.url && !tested.has(f.location.url)) unconfirmed.add(f.subject);
  }
  for (const s of previous.checks?.find((c) => c.id === checkId)?.subjects ?? []) seen.add(s.id);
  return { unconfirmed, seen, leaked };
}
