// What was read, from facts (docs/review.md, "What was read"). The tool log says which lines of which files the assistant was shown
// (tool-log.mjs). This module works out which things on VSG's list that covers, so that the rest can be sent back. "Opened" means read:
// lines that only a search showed do not count, and are named apart. It says that the code was read, never that it was judged rightly.
import fs from 'node:fs';
import path from 'node:path';
import { MAX_REQUIRED_FILES } from './judged.mjs';
import { addLines } from './tool-log.mjs';
import { handlerRanges, knownRanges, sqlRanges } from './relate.mjs';

export const readingPath = (out) => path.join(out, 'agent', 'reading.json');
const DATABASE_SQL = /(^|\/)supabase\/.*\.sql$/i;

/** One Map file -> ranges out of many. */
export function joinOpened(maps) {
  const all = new Map();
  for (const m of maps) for (const [file, ranges] of m) for (const [a, b] of ranges) addLines(all, file, a, b);
  return all;
}
/** What one or more logs show together: { opened, searched, unclear: Set of files, blind }. A log is what tool-log.mjs returns, or a kept one. */
export function joinSeen(logs) {
  const unclear = new Set(logs.flatMap((l) => [...(l.unclear ?? [])]));
  return { opened: joinOpened(logs.map((l) => l.opened)), searched: joinOpened(logs.map((l) => l.searched ?? new Map())), unclear, blind: logs.some((l) => l.blind === true) };
}
export const packSeen = (seen) => ({ opened: packOpened(seen.opened), ...(seen.searched?.size ? { searched: packOpened(seen.searched) } : {}), unclear: [...seen.unclear].sort(), ...(seen.blind ? { blind: true } : {}) });
export const unpackSeen = (kept) => ({ opened: unpackOpened(kept?.opened), searched: unpackOpened(kept?.searched), unclear: new Set((Array.isArray(kept?.unclear) ? kept.unclear : []).filter((x) => typeof x === 'string')), blind: kept?.blind === true });
export const packOpened = (opened) => Object.fromEntries([...opened].sort(([a], [b]) => (a < b ? -1 : 1)));
export const unpackOpened = (packed) => new Map(Object.entries(packed ?? {}).filter(([, r]) => Array.isArray(r) && r.every((x) => Array.isArray(x) && Number.isInteger(x[0]) && Number.isInteger(x[1]))));

/** A whole-app question without files of its own: no list of lines can answer whether it was looked at. */
export const isWhole = (item) => item.kind === 'area' && !item.detail?.files?.length;

/**
 * Tells for the items of one project whether what was opened covers them. An item counts as opened when at least half of its own lines
 * were shown: the handler and what it uses in that file, the SQL statements about a table, each file of an entry-point item.
 * Returns opened(item, map), and opened.state(item, seen): "opened", "unclear" when the log cannot tell, "searched" when a search showed
 * lines of it and nobody read it, or "unopened".
 */
export function openedItems(repo) {
  const cache = new Map();
  const lengths = new Map();
  const length = (file) => {
    if (!lengths.has(file)) { let n = 0; try { n = fs.readFileSync(path.join(repo, file), 'utf8').replace(/\r?\n$/, '').split(/\r?\n/).length; } catch { /* gone */ } lengths.set(file, n); }
    return lengths.get(file);
  };
  /** [{ file, start, end }]: the lines that are the item's own. */
  const ownLines = (item) => {
    if (cache.has(item.id)) return cache.get(item.id);
    let out;
    if (item.kind === 'area') out = (item.detail?.files ?? []).slice(0, MAX_REQUIRED_FILES).map((file) => ({ file, start: 1, end: length(file) }));
    else {
      const ranges = item.kind === 'route' || item.kind === 'action' ? handlerRanges(repo, item) : item.detail?.source || !DATABASE_SQL.test(item.file) ? knownRanges(repo, item) : sqlRanges(repo, item.file, item);
      out = (ranges.length ? ranges : [{ start: item.line, end: item.line }]).map((r) => ({ file: item.file, start: r.start, end: Math.min(r.end, length(item.file)) }));
    }
    cache.set(item.id, out);
    return out;
  };
  const shown = (opened, { file, start, end }) => (opened.get(file) ?? []).reduce((n, [a, b]) => n + Math.max(0, Math.min(b, end) - Math.max(a, start) + 1), 0);
  const enough = (n, total) => total === 0 || n >= total / 2;
  const covers = (item, opened) => {
    if (isWhole(item)) return false;
    const own = ownLines(item);
    if (item.kind === 'area') return own.every((r) => enough(shown(opened, r), r.end));
    const total = own.reduce((n, r) => n + Math.max(0, r.end - r.start + 1), 0);
    return total > 0 && enough(own.reduce((n, r) => n + shown(opened, r), 0), total);
  };
  // a table no SQL in the project creates has only the lines that use it: finding those is all there is to read
  const usedOnly = (item) => item.kind === 'table' && item.detail?.source === 'code';
  covers.state = (item, seen) => (covers(item, seen.opened) || (usedOnly(item) && covers(item, joinOpened([seen.opened, seen.searched ?? new Map()]))) ? 'opened' : seen.blind || ownLines(item).some((r) => seen.unclear.has(r.file)) ? 'unclear' : ownLines(item).some((r) => shown(seen.searched ?? new Map(), r) > 0) ? 'searched' : 'unopened');
  return covers;
}

/** The record vsg review keeps of what was read, when it belongs to this run, else null. */
export function readReading(out, runId) {
  let doc = null;
  try { doc = JSON.parse(fs.readFileSync(readingPath(out), 'utf8')); } catch { return null; }
  return doc?.runId === runId && doc.items && typeof doc.items === 'object' ? doc : null;
}

export function writeReading(out, doc) {
  const file = readingPath(out);
  const temp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temp, `${JSON.stringify(doc, null, 1)}\n`);
  fs.renameSync(temp, file);
}

/** What an earlier review opened and that did not change since. */
export const keptReading = (carried) => ({ basis: 'log', items: Object.fromEntries((carried?.part.items ?? []).filter((x) => x.answer === 'read').map((x) => [x.item, { by: 'earlier' }])) });
