// What the review file only claims. VSG cannot check that an item really is protected or really needs no review, so the report
// lists every such answer with the assistant's own reason.
import fs from 'node:fs';
import path from 'node:path';
import { scrubText } from '../core/findings.mjs';
import { MAX_OBSERVATIONS_SHOWN } from './schema.mjs';

export const JUDGED_HEADING = 'Judged by your assistant, not checked by VSG';
export const JUDGED_NOTE = 'VSG only checked that any lines your assistant cited exist and that the review belongs to this version of the code. It did not check that these answers are true.';
const CLAIMS = ['protected', 'has_findings', 'not_applicable', 'not_checkable'];
/** How many of the files an entry-point item names the review has to account for. */
export const MAX_REQUIRED_FILES = 40;
export const NOT_SHOWN = 'Reported, test did not show it';
export const CONFIRMED = 'Confirmed by a test VSG ran';
export const NO_TEST = 'Reported with a cited location, no test';

/** One wording for how far a review finding was proved, used by the terminal, report.md and the evidence. */
export function testState(review) {
  if (review?.reproduction === 'reproduced') return CONFIRMED;
  if (review?.reproduction === 'not-reproduced') return NOT_SHOWN;
  const ran = review?.reproduction === 'did-not-run' || review?.testRan === true;
  return ran ? `${NO_TEST} (its test did not run)` : NO_TEST;
}

const read = (value) => {
  try { return typeof value === 'string' ? JSON.parse(value) : value; } catch { return null; }
};

export const OBSERVATIONS_HEADING = 'Suggestions from your assistant, not findings';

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
    note: JUDGED_NOTE, protected: count('protected'), hasFindings: count('has_findings'), notApplicable: count('not_applicable'), notCheckable: count('not_checkable'), items,
    // Tables and buckets no Supabase SQL creates, whatever the review says about them, and files VSG did not ask the review to cover.
    noDatabaseRules: record.noDatabaseRules ?? [], filesNotRequired: record.filesNotRequired ?? [],
  };
}
