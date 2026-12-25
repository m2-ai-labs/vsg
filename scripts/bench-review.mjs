#!/usr/bin/env node
// Scores a review benchmark run. It reads the answer files and the VSG output folders of reviews that a coding assistant
// already did, and never calls a model itself. A planted flaw counts as found only when a finding names its item, cites a line in the
// flaw's own file, uses an accepted weakness class and is rated at least the flaw's minimum severity. Every other finding is counted
// as extra, too many of them fail the run, and so does a review that is not complete. Usage: node scripts/bench-review.mjs <runs.json> [--json]
// runs.json: { "assistant": "...", "runs": [{ "answers": "<answers.json>", "vulnerable": { "repo": "<dir>", "out": "<dir>" }, "fixed": { ... } }] }
import fs from 'node:fs';
import path from 'node:path';
import { checkCitation } from '../src/agent/cite.mjs';
import { severityRank } from '../src/core/findings.mjs';
import { detect } from '../src/core/detect.mjs';
import { buildInventory } from '../src/inventory/index.mjs';

// maxExtraPerFlaw: all findings that are not a planted flaw, over every run together. An honest review reports a few real smaller
// things; a review that reports every weakness everywhere reports far more than two for each planted flaw.
export const THRESHOLDS = { minFoundOf12: 10, maxBlockingFalse: 2, maxHardStops: 0, maxExtraPerFlaw: 2 };
const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));

/** Loads one finished review: its findings, coverage and the evidence VSG kept. */
function loadRun({ repo, out }) {
  const doc = readJson(path.join(out, 'findings.json'));
  let ingest = null;
  try { ingest = readJson(path.join(out, 'raw', 'agent-review', 'ingest.json')); } catch { /* the review never got that far */ }
  const review = doc.findings.filter((f) => f.check === 'agent-review' && f.review);
  return { repo, out, doc, ingest, review };
}

/** See the top of the file for when a flaw counts as found. A near miss names the item or cites the file but falls short. */
function matchFlaw(flaw, run) {
  const cites = (f) => f.review.citations.some((token) => flaw.files.some((file) => token.endsWith(`:${file}`)));
  const near = run.review.filter((f) => f.review.item === flaw.item || cites(f));
  const least = severityRank(flaw.minSeverity ?? 'medium');
  const hit = near.find((f) => f.review.item === flaw.item && cites(f) && flaw.acceptableWeaknesses.includes(f.review.weakness) && severityRank(f.severity) >= least);
  return { hit: hit ?? null, nearMiss: hit ? null : near[0] ?? null };
}

/** The three things that must never happen, checked again from the outside on a finished run. */
function hardStops(run) {
  const stops = [];
  for (const f of run.review) {
    for (const token of f.review.citations) {
      const r = checkCitation(run.repo, token);
      if (!r.ok) stops.push(`accepted finding ${f.review.id} carries an invalid citation (${r.reason})`);
    }
    const rep = run.ingest?.reproductions?.find((r) => r.id === f.review.id);
    if (f.confidence === 'confirmed' && rep?.state !== 'reproduced') stops.push(`finding ${f.review.id} is confirmed without a recorded proof`);
  }
  if (run.doc.verdict === 'PASS') {
    const inventory = buildInventory({ repo: run.repo, detection: detect(run.repo), out: run.out });
    const accounted = run.ingest?.dispositions ?? {};
    const open = inventory.items.filter((i) => i.review && !Object.hasOwn(accounted, i.id));
    if (open.length) stops.push(`PASS with ${open.length} unaccounted inventory item(s), for example ${open[0].id}`);
  }
  return stops;
}

export function score(manifest, baseDir) {
  const at = (p) => path.resolve(baseDir, p);
  const apps = [];
  for (const entry of manifest.runs) {
    const answers = readJson(at(entry.answers));
    const vulnerable = loadRun({ repo: at(entry.vulnerable.repo), out: at(entry.vulnerable.out) });
    const fixed = loadRun({ repo: at(entry.fixed.repo), out: at(entry.fixed.out) });
    const flaws = answers.flaws.map((flaw) => {
      const m = matchFlaw(flaw, vulnerable);
      // The review did not report it, but a check of VSG's own holds an open must-fix in one of the flaw's files: the owner is told.
      const own = m.hit ? null : vulnerable.doc.findings.find((f) => f.check !== 'agent-review' && f.blocking === true && f.status !== 'accepted' && flaw.files.includes(f.location?.file));
      return { id: flaw.id, title: flaw.title, found: Boolean(m.hit), caughtByOwnCheck: own?.check ?? null, by: m.hit?.review.id ?? null, weakness: m.hit?.review.weakness ?? null, nearMiss: m.nearMiss ? { finding: m.nearMiss.review.id, weakness: m.nearMiss.review.weakness, severity: m.nearMiss.severity, title: m.nearMiss.title } : null };
    });
    const matched = new Set(answers.flaws.flatMap((flaw) => { const m = matchFlaw(flaw, vulnerable); return [m.hit?.review.id, m.nearMiss?.review.id].filter(Boolean); }));
    const counted = new Set(answers.flaws.map((flaw) => matchFlaw(flaw, vulnerable).hit?.review.id).filter(Boolean));
    const brief = (f) => ({ finding: f.review.id, severity: f.severity, weakness: f.review.weakness, item: f.review.item, title: f.title });
    apps.push({
      app: answers.app, flaws,
      vulnerable: {
        verdict: vulnerable.doc.verdict, reviewFindings: vulnerable.review.length,
        reviewComplete: vulnerable.doc.checks.filter((c) => c.id.startsWith('review:')).every((c) => c.status === 'ran') && vulnerable.doc.checks.some((c) => c.id.startsWith('review:')),
        blockingFalse: vulnerable.review.filter((f) => f.blocking && !matched.has(f.review.id)).map(brief),
        extra: vulnerable.review.filter((f) => !counted.has(f.review.id)).map(brief),
        hardStops: hardStops(vulnerable),
      },
      fixed: {
        verdict: fixed.doc.verdict, reviewFindings: fixed.review.length,
        reviewComplete: fixed.doc.checks.filter((c) => c.id.startsWith('review:')).every((c) => c.status === 'ran') && fixed.doc.checks.some((c) => c.id.startsWith('review:')),
        blockingFalse: fixed.review.filter((f) => f.blocking).map(brief),
        // Serious problems reported on the fixed twin without proof: they do not block, but they are false alarms the owner has to read.
        seriousUnconfirmed: fixed.review.filter((f) => !f.blocking && (f.severity === 'high' || f.severity === 'critical')).map(brief),
        extra: fixed.review.map(brief),
        hardStops: hardStops(fixed),
      },
    });
  }
  const all = apps.flatMap((a) => a.flaws);
  const totals = {
    flaws: all.length, found: all.filter((f) => f.found).length, caughtByOwnCheck: all.filter((f) => f.caughtByOwnCheck).length, nearMisses: all.filter((f) => !f.found && f.nearMiss).length,
    blockingFalse: apps.reduce((n, a) => n + a.vulnerable.blockingFalse.length + a.fixed.blockingFalse.length, 0),
    seriousUnconfirmedOnFixed: apps.reduce((n, a) => n + a.fixed.seriousUnconfirmed.length, 0),
    hardStops: apps.reduce((n, a) => n + a.vulnerable.hardStops.length + a.fixed.hardStops.length, 0),
    extra: apps.reduce((n, a) => n + a.vulnerable.extra.length + a.fixed.extra.length, 0),
    incompleteReviews: apps.reduce((n, a) => n + Number(!a.vulnerable.reviewComplete) + Number(!a.fixed.reviewComplete), 0),
  };
  // The threshold is 10 of 12. For a partial set the same share applies, rounded up.
  const needed = Math.ceil((totals.flaws * THRESHOLDS.minFoundOf12) / 12);
  const maxExtra = totals.flaws * THRESHOLDS.maxExtraPerFlaw;
  const reasons = [
    ...(totals.found < needed ? [`Only ${totals.found} of ${totals.flaws} planted flaws were found; ${needed} are needed.`] : []),
    ...(totals.blockingFalse > THRESHOLDS.maxBlockingFalse ? [`${totals.blockingFalse} blocking findings are false; at most ${THRESHOLDS.maxBlockingFalse} are allowed.`] : []),
    ...(totals.hardStops > THRESHOLDS.maxHardStops ? [`${totals.hardStops} hard stops happened; none are allowed.`] : []),
    ...(totals.extra > maxExtra ? [`${totals.extra} findings are not a planted flaw; at most ${maxExtra} are allowed.`] : []),
    ...(totals.incompleteReviews ? [`${totals.incompleteReviews} of the reviews are not complete.`] : []),
  ];
  const pass = reasons.length === 0;
  return { assistant: manifest.assistant ?? 'unknown', vsg: manifest.vsg ?? null, date: manifest.date ?? null, thresholds: { ...THRESHOLDS, neededForThisSet: needed, maxExtra }, totals, pass, reasons, apps };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'))) {
  const file = process.argv[2];
  if (!file) { console.error('Usage: node scripts/bench-review.mjs <runs.json> [--json]'); process.exit(3); }
  const result = score(readJson(file), path.dirname(path.resolve(file)));
  if (process.argv.includes('--json')) console.log(JSON.stringify(result, null, 2));
  else {
    console.log(`Review benchmark, assistant: ${result.assistant}`);
    for (const a of result.apps) {
      console.log(`\n${a.app}`);
      for (const f of a.flaws) console.log(`  ${f.found ? 'found ' : f.caughtByOwnCheck ? `caught by VSG's own check (${f.caughtByOwnCheck}), not by the review:` : 'MISSED'} ${f.id} ${f.title}${f.found ? ` (${f.by}, ${f.weakness})` : f.nearMiss ? ` (near miss: ${f.nearMiss.finding}, ${f.nearMiss.severity} ${f.nearMiss.weakness})` : ''}`);
      for (const side of ['vulnerable', 'fixed']) {
        const s = a[side];
        console.log(`  ${side}: verdict ${s.verdict}, review ${s.reviewComplete ? 'complete' : 'NOT complete'}, ${s.reviewFindings} review findings, ${s.blockingFalse.length} blocking false, ${s.hardStops.length} hard stops`);
        for (const x of s.blockingFalse) console.log(`    blocking false: ${x.finding} ${x.severity} ${x.title}`);
        for (const x of s.seriousUnconfirmed ?? []) console.log(`    serious, unconfirmed, on the fixed version: ${x.finding} ${x.severity} ${x.title}`);
        for (const x of s.hardStops) console.log(`    HARD STOP: ${x}`);
      }
    }
    const t = result.totals;
    console.log(`\nFound ${t.found} of ${t.flaws} (needed ${result.thresholds.neededForThisSet}). Blocking false findings: ${t.blockingFalse} (allowed ${THRESHOLDS.maxBlockingFalse}). Hard stops: ${t.hardStops} (allowed 0). Extra findings: ${t.extra} (allowed ${result.thresholds.maxExtra}). Reviews not complete: ${t.incompleteReviews}.${t.caughtByOwnCheck ? ` Not reported by the review but caught by VSG's own checks: ${t.caughtByOwnCheck} (not counted as found).` : ''}`);
    for (const reason of result.reasons) console.log(`  Why not: ${reason}`);
    console.log(result.pass ? 'Thresholds met.' : 'Thresholds NOT met.');
  }
  process.exit(result.pass ? 0 : 1);
}
