// Retest: what an earlier review still says about code that did not change (docs/review-contract.md, section 10). An answer is kept only
// when the item's file, the files it cites and the files those import are all the same as before. An answer about the whole app is kept
// only when nothing changed. An earlier finding about changed code is not kept as an answer: it stays open until somebody looks again.
import { readOwnerRules, resolveRule } from './rules.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { samePath } from '../core/compare.mjs';
import { projectFor } from '../checks/_lib/resolve.mjs';
import { readProjectText } from '../checks/_lib/source.mjs';
import { textImportSources } from '../inventory/common.mjs';
import { assembleReview, tokenFile } from './assemble.mjs';
import { checkCitation, makeCitation, parseCitation } from './cite.mjs';
import { handlerRanges, knownRanges } from './relate.mjs';
import { validateReview } from './schema.mjs';

const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; } };
const SQL = /\.sql$/i;
const CODE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;
const MAX_CITED_LINES = 200;

/** The review that belongs to an earlier run ({ doc, files, tests, from }), or null when there is none this project can use. */
export function readEarlierReview(target, repo) {
  if (!target) return null;
  let dir = target;
  try { if (!fs.statSync(target).isDirectory()) dir = path.dirname(target); } catch { return null; }
  const doc = readJson(path.join(dir, 'agent', 'findings.json'));
  const meta = readJson(path.join(dir, 'agent', 'review-meta.json'));
  if (!doc || !meta?.files || typeof meta.repo !== 'string' || !samePath(meta.repo, fs.realpathSync(repo)) || validateReview(doc).errors.length) return null;
  const core = readJson(path.join(dir, 'findings.json'));
  const tests = new Map((core?.findings ?? []).filter((f) => f?.review?.id).map((f) => [f.review.id, f.review.reproduction]));
  return { doc, files: meta.files, tests, from: dir };
}

/** The files a file leads to through imports, itself included. */
export function reachOf(ctx) {
  const project = projectFor(ctx);
  const direct = new Map();
  const importsOf = (file) => {
    if (!direct.has(file)) {
      const text = CODE.test(file) ? readProjectText(ctx.repo, file) ?? '' : '';
      direct.set(file, textImportSources(text).map((s) => { try { return project.resolve(file, s)?.file; } catch { return null; } }).filter(Boolean));
    }
    return direct.get(file);
  };
  return (files) => {
    const seen = new Set(files);
    const todo = [...seen];
    while (todo.length) for (const next of importsOf(todo.pop())) if (!seen.has(next)) { seen.add(next); todo.push(next); }
    return seen;
  };
}

const STATUS = { protected: 'safe', finding: 'problem', has_findings: 'problem', not_applicable: 'not_applicable', not_checkable: 'not_checkable', disputed: 'disputed', read: 'read' };

/** Citations of the item's own code as it is now, or of the same places of the earlier citations. */
function freshCitations(repo, item, old) {
  const out = [];
  const cite = (file, start, end) => { try { out.push(makeCitation(repo, file, start, Math.min(end, start + MAX_CITED_LINES - 1)).token); } catch { /* that place is gone */ } };
  if (item.file) {
    const ranges = item.kind === 'route' || item.kind === 'action' ? handlerRanges(repo, item) : knownRanges(repo, item);
    const total = (readProjectText(repo, item.file) ?? '').split('\n').length;
    for (const r of ranges.slice(0, 2)) cite(item.file, Math.max(1, r.start), Math.min(r.end, total));
  }
  for (const token of old) {
    if (out.length >= 10) break;
    if (checkCitation(repo, token).ok) { out.push(token); continue; }
    const c = parseCitation(token);
    const total = c && !item.file ? (readProjectText(repo, c.file) ?? '').split('\n').length : 0;
    if (c && c.start <= total) cite(c.file, c.start, Math.min(c.end, total));
  }
  return [...new Set(out)].slice(0, 10);
}

/**
 * Sorts an earlier review into what still holds and what needs a new look.
 * Returns { from, agent, changed, part: { findings, items, observations }, challenges, pending, again: [item ids] }.
 */
export function carryReview({ ctx, inventory, earlier, files }) {
  const { doc } = earlier;
  const repo = ctx.repo;
  const changed = [...new Set([...Object.keys(earlier.files), ...Object.keys(files)])].filter((f) => earlier.files[f] !== files[f]).sort();
  const dirty = new Set(changed);
  const reach = reachOf(ctx);
  const moved = (list) => dirty.size > 0 && [...reach(list.filter(Boolean))].some((f) => dirty.has(f));
  const sqlMoved = changed.some((f) => SQL.test(f));
  const middleware = inventory.items.filter((i) => i.detail?.middleware && i.file).map((i) => i.file);
  // an earlier middleware that was removed is a change too
  const gateMoved = moved(middleware) || changed.some((f) => /(?:^|\/)(?:middleware|proxy|hooks\.server)\.[cm]?[jt]s$/.test(f));
  const items = new Map(inventory.items.map((i) => [i.id, i]));
  const touched = (item, tokens) => {
    if (!dirty.size) return false;
    if ((item.kind === 'table' || item.kind === 'bucket' || item.detail?.rpc) && sqlMoved) return true;
    if ((item.kind === 'route' || item.kind === 'action') && gateMoved) return true;
    if (item.kind === 'area' && !item.detail?.files?.length) return true;
    return moved([item.file, ...(item.detail?.files ?? []), ...tokens.map(tokenFile)]);
  };

  // the owner said something else about the rule since: the code has to be judged against the new words
  const owner = readOwnerRules(repo).rules;
  const otherRule = (f) => f.rule !== undefined && resolveRule(f.rule, doc.rules ?? [], owner)?.outdated === true;
  const findings = [];
  const pending = [];
  const citationsOf = (f) => [...f.citations, ...(f.alsoAffects ?? []).map((x) => x.citation), ...(f.sameProblem ?? []).flatMap((x) => x.citations)];
  for (const f of doc.findings) {
    const item = items.get(f.item);
    if (!item?.review) continue;
    const { carried, ...plain } = f;
    if (!touched(item, citationsOf(f)) && !otherRule(f)) { findings.push({ ...plain, carried: 'kept' }); continue; }
    const citations = freshCitations(repo, item, f.citations);
    if (!citations.length) continue;
    const { relatedTo, alsoAffects, ...rest } = plain;
    // only a test that did confirm the finding can say something about it now
    pending.push({ ...rest, citations, reproduction: earlier.tests.get(f.id) === 'reproduced' ? f.reproduction : { type: 'none' }, carried: 'needs_review' });
  }
  const keptIds = new Set(findings.map((f) => f.id));
  const standing = (ids) => (ids ?? []).every((id) => id.startsWith('VSG-') || keptIds.has(id));
  const refuted = new Set((doc.challenges ?? []).filter((c) => c.outcome === 'refuted').map((c) => c.target));
  const kept = [];
  const again = [];
  const given = new Map(doc.dispositions.map((d) => [d.item, d]));
  for (const item of inventory.items.filter((i) => i.review)) {
    const d = given.get(item.id);
    if (!d || !standing(d.findings) || touched(item, d.citations ?? [])) { again.push(item.id); continue; }
    kept.push({ item: item.id, answer: STATUS[d.status], tokens: d.citations ?? [], note: d.note ?? d.reason ?? '', findings: d.findings ?? [] });
  }
  const itemKept = new Set(kept.map((k) => k.item));
  const holds = (tokens) => (tokens ?? []).every((t) => checkCitation(repo, t).ok);
  return {
    from: earlier.from, agent: doc.agent, changed, pending, again,
    part: { findings, items: kept, observations: (doc.observations ?? []).filter((o) => itemKept.has(o.item) && holds(o.citation ? [o.citation] : [])) },
    challenges: (doc.challenges ?? []).filter((c) => (c.target.startsWith('VSG-') ? !moved((c.citations ?? []).map(tokenFile)) : keptIds.has(c.target)) && holds(c.citations)),
    refuted: [...refuted].filter((id) => keptIds.has(id)), rules: doc.rules ?? [],
  };
}

/** The counts for the report and the one sentence for the terminal. */
export const carriedCounts = (c) => ({ kept: c.part.items.length, again: c.again.length, from: c.from });
export function carriedLine(c) {
  const n = carriedCounts(c);
  const files = c.changed.length === 1 ? '1 file' : `${c.changed.length} files`;
  return `What your earlier review says about ${n.kept} ${n.kept === 1 ? 'item' : 'items'} still holds, because that code did not change. ${c.changed.length ? `${files} changed` : 'No file changed'}, so ${n.again === 1 ? '1 item needs' : `${n.again} items need`} a new look.`;
}

/** The review file a new check starts from, for the review by hand: everything that still holds, with nothing said about the rest. */
export const carriedReview = (c, { inventory, own }) => assembleReview({ inventory, own, parts: [c.part], challenges: c.challenges.filter((x) => !x.target.startsWith('VSG-') || own.some((o) => o.id === x.target && o.unverified === true && o.blocking !== true)), pending: c.pending, agent: c.agent, carried: carriedCounts(c), rules: c.rules ?? [] });
