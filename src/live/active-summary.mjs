// What the two active tests did, in words, for report.md, findings.json and the terminal (docs/live-contract.md, section 7). Built from
// the evidence the two checks write; nothing here reads an answer from the site.
import { cleanLine } from '../core/findings.mjs';

export const ACTIVE_LIMITS = 'At most 2 requests a second, 500 requests in one run; the active requests stop after 10 minutes; no more than 1 MiB of an answer is read.';
export const ACTIVE_NOT_TESTED = [
  'Database views that the migrations do not show to a visitor, and database functions (RPC).',
  'File storage and its buckets.',
  'What a signed-in user can read through the database API (only a visitor who is not signed in is tried).',
  'In the cross-account test, apps whose browser talks to Supabase directly: only addresses on your own site are asked.',
  'Anything that changes data: only GET requests are sent.',
];

// what a builder calls each live check, for the lines that would otherwise print its internal name
const NAMES = {
  'live-basic': 'the live site check',
  'live-js-secrets': 'the served JavaScript check',
  'live-supabase-exposure': 'the database exposure test',
  'live-isolation': 'the cross-account test',
};
export const builderName = (id) => NAMES[id] ?? id;

const parse = (files) => {
  const value = files?.['summary.json'];
  if (typeof value !== 'string') return value ?? null;
  try { return JSON.parse(value); } catch { return null; }
};

const LIVE_MODES = new Set(['url', 'release']);
/** Why a test left no evidence of its own, from the run's coverage: the check's reason says what it needs. */
const whyNot = (coverage, id) => {
  const entry = coverage?.find((c) => c.id === id);
  return entry && entry.status !== 'ran' ? String(entry.reason || 'see the report') : null;
};

/**
 * A live run says for each active test what it did, or that it did not run and why. null outside a live run.
 * `run` is { mode, coverage, raw }.
 */
export function activeTests({ mode, coverage, raw }) {
  if (!LIVE_MODES.has(mode)) return null;
  const database = parse(raw?.['live-supabase-exposure']);
  const isolation = parse(raw?.['live-isolation']);
  const databaseWhy = database ? null : whyNot(coverage, 'live-supabase-exposure');
  const isolationWhy = isolation ? isolation.didNotRun : whyNot(coverage, 'live-isolation');
  if (!database && !isolation && !databaseWhy && !isolationWhy) return null;
  const tried = Boolean(database || isolation?.resources?.length);
  return {
    database: database ? { host: hostOf(database.project), tables: database.tables, notRun: database.notRun } : databaseWhy ? { didNotRun: databaseWhy } : null,
    addresses: isolation ? { resources: isolation.resources, notRun: isolation.notRun, ...(isolation.siblingRequests ? { siblingRequests: isolation.siblingRequests } : {}), ...(isolationWhy ? { didNotRun: isolationWhy } : {}) } : isolationWhy ? { resources: [], notRun: [], didNotRun: isolationWhy } : null,
    limits: tried ? ACTIVE_LIMITS : null,
    notTested: !tried ? [] : database ? ['Tables that are not in your project files.', ...ACTIVE_NOT_TESTED] : ACTIVE_NOT_TESTED,
  };
}

function hostOf(address) {
  try { return new URL(address).host; } catch { return String(address); }
}

/** Plain lines, without markup. The caller makes them safe for where they go. */
export function activeLines(tests) {
  if (!tests) return [];
  const out = [];
  const { database, addresses } = tests;
  if (database?.didNotRun) out.push(`Database exposure test: not run. ${database.didNotRun.replace(/^The database exposure test (?:was not run[.:]|did not run:) */, '')}`);
  else if (database) {
    out.push(`Database tested: ${database.host}`);
    for (const t of database.tables ?? []) {
      const count = t.rowsVisibleToVisitor >= 1 ? ` (${t.rowsVisibleToVisitor} row(s))` : '';
      const columns = t.columnsAsked !== undefined ? ` Columns asked one by one: ${t.columnsAsked} of ${t.columnsKnown} known.` : '';
      out.push(`Table ${t.table}: ${t.meaning}${count}.${columns}`);
    }
    for (const t of database.notRun ?? []) out.push(`Table ${t.table}: not asked (${t.why}).`);
  }
  if (addresses) {
    if (addresses.didNotRun) out.push(`Cross-account test: not run. ${addresses.didNotRun.replace(/^The cross-account test was not run\. */, '')}`);
    for (const r of addresses.resources ?? []) {
      const hand = r.acceptedByHand;
      const note = hand ? ` Accepted as checked by hand by ${hand.by} on ${hand.on}, until ${hand.until}: ${hand.reason}` : '';
      out.push(`Address GET ${r.resource}: visitor: ${r.visitorOutcome} (HTTP ${r.visitor ?? 'none'}); account B: ${r.accountBOutcome} (HTTP ${r.accountB ?? 'none'}).${note}`);
    }
    for (const r of addresses.notRun ?? []) out.push(`Address GET ${r.label}: not asked (${r.why}).`);
    if (addresses.siblingRequests) out.push(`Also sent: ${addresses.siblingRequests} sibling request(s), a listed address asked again with a made-up id, to tell a page's standard text from account A's data.`);
  }
  if (tests.limits) out.push(`Limits: ${tests.limits}`);
  return out.map((l) => cleanLine(l));
}
