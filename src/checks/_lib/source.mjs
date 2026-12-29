// Bounded, read-only access to project files for the in-house checks (at most 1 MiB per file and 64 MiB per run, so a huge project cannot exhaust memory).
// Paths are posix and relative to the project root. Symbolic links and dependency folders are never followed or read.
// One run shares one cache: a file that several checks ask for is read once and counts once against the budget.
import fs from 'node:fs';
import path from 'node:path';
import { listFiles } from '../../core/detect.mjs';
import { isBundle, passOver } from '../../core/generated.mjs';
import { decodeText, primedScope } from '../../core/scope.mjs';
import { tick } from './budget.mjs';

export const MAX_FILE_BYTES = 1024 * 1024;
export const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
/** Files over the read limit can still be searched, a piece at a time (searchPieces): at most this much of one file and of one run. */
export const MAX_SEARCH_FILE_BYTES = 64 * 1024 * 1024;
export const MAX_SEARCH_TOTAL_BYTES = 256 * 1024 * 1024;
const PIECE_BYTES = 1024 * 1024;
// text kept on both sides of a piece, so that nothing is cut in two at a boundary
const PIECE_PAD = 64 * 1024;

/** The read cache of one run: what was read, what was refused and why, and how much of the budget is spent. */
export const newReadStore = () => ({ results: new Map(), used: 0, searched: 0, skipped: [], lost: new Map() });

const stores = new WeakMap(); // ctx -> store, for a ctx that was made without one
const lists = new WeakMap(); // ctx -> file list
const storeOf = (ctx) => {
  if (ctx.reads) return ctx.reads;
  if (!stores.has(ctx)) stores.set(ctx, newReadStore());
  return stores.get(ctx);
};

/** Every project file (posix relative paths), listed once per run. */
export function projectFiles(ctx) {
  if (!lists.has(ctx)) lists.set(ctx, listFiles(ctx.repo, ctx.nestedRepos));
  return lists.get(ctx);
}

const base = (rel) => rel.slice(rel.lastIndexOf('/') + 1);
// Manifests and settings are read by the checks whatever their extension says.
const ALWAYS_MATTERS = /^(?:package\.json|requirements.*\.txt|vsg\.config\.json|vsg\.accept\.json|\.env.*)$/i;
const DATA_NAME = /\.(?:json|jsonc|json5|geojson|ipynb|csv|tsv|svg|map|lock|txt|log|xml|ya?ml|html?|md|mdx|snap)$|\.min\.[cm]?js$|^(?:bun\.lockb|go\.sum)$/i;

/** A "generatedFiles" entry of vsg.config.json: a file, a folder ending in /, or a name pattern with * (which stays in one folder). */
export function declaredAs(pattern, rel) {
  const wanted = String(pattern).replace(/\\/g, '/').replace(/^\.\//, '');
  if (wanted.endsWith('/')) return rel.startsWith(wanted);
  return new RegExp(`^${wanted.split('*').map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*')}$`).test(rel);
}

/** True when a file holds data that no check needs in order to judge the project, so not reading it costs no coverage. */
function isData(repo, full, rel, size) {
  if (!ALWAYS_MATTERS.test(base(rel)) && (DATA_NAME.test(base(rel)) || isBundle(full, rel))) return true;
  if (!ALWAYS_MATTERS.test(base(rel)) && (primedScope(repo)?.generated ?? []).some((pattern) => declaredAs(pattern, rel))) return true;
  // what the walk passed over for its content (a data dump, generated code): the same answer for every reader
  const memo = primedScope(repo)?.memo;
  const key = `file:${rel}`;
  return !!(memo?.has(key) ? memo.get(key) : passOver(full, rel, size));
}

/** Lists one file under "Not looked at", once. For a check that leaves a file out for a reason the walk did not already give. */
export function noteNotLookedAt(ctx, file, why) {
  const list = ctx.detection?.notLookedAt;
  if (list && !list.some((entry) => entry.path === file)) list.push({ path: file, why });
}

const projectPath = (ctx, rel) => {
  const root = path.resolve(ctx.repo);
  const full = path.resolve(root, rel);
  return full === root || full.startsWith(root + path.sep) ? full : null;
};

/** The size of a regular file that is over the read limit, or 0 for anything else. */
export function largeFileSize(ctx, rel) {
  const full = projectPath(ctx, rel);
  if (!full) return 0;
  try {
    const stat = fs.lstatSync(full);
    return stat.isFile() && stat.size > MAX_FILE_BYTES ? stat.size : 0;
  } catch { return 0; }
}

/** True when not reading this large file costs no coverage, for a check that only judges code and settings. */
export const isDataFile = (ctx, rel) => isData(ctx.repo, projectPath(ctx, rel), rel, largeFileSize(ctx, rel));

/**
 * Reads a large text file in bounded pieces, for a check that only searches it. `visit({ text, from, to, linesBefore })` is called in
 * order; it answers for what starts at index from..to of `text` (the rest is surrounding context) and `linesBefore` lines came before
 * `text`. Returns { why: '' } when the whole file was seen, otherwise why it was not.
 */
export function searchPieces(ctx, rel, visit) {
  const store = storeOf(ctx);
  const full = projectPath(ctx, rel);
  if (!full) return { why: 'outside the project' };
  let fd;
  try {
    const stat = fs.lstatSync(full);
    if (!stat.isFile()) return { why: 'not a regular file' };
    if (stat.size > MAX_SEARCH_FILE_BYTES) return { why: 'larger than 64 MiB' };
    if (store.searched + stat.size > MAX_SEARCH_TOTAL_BYTES) return { why: 'run search budget spent' };
    store.searched += stat.size;
    fd = fs.openSync(full, 'r');
    const chunk = Buffer.alloc(PIECE_BYTES);
    let decoder;
    let text = '';
    let from = 0;
    let linesBefore = 0;
    for (;;) {
      const n = fs.readSync(fd, chunk, 0, chunk.length, null);
      decoder ??= new TextDecoder(chunk[0] === 0xff && chunk[1] === 0xfe ? 'utf-16le' : chunk[0] === 0xfe && chunk[1] === 0xff ? 'utf-16be' : 'utf-8');
      const more = decoder.decode(chunk.subarray(0, n), { stream: n > 0 });
      if (more.includes('\0')) return { why: 'not readable as text' };
      text += more;
      const last = n === 0;
      const to = last ? text.length : text.length - PIECE_PAD;
      if (to > from) {
        visit({ text, from, to, linesBefore });
        const cut = Math.max(0, to - PIECE_PAD);
        for (let i = text.indexOf('\n'); i !== -1 && i < cut; i = text.indexOf('\n', i + 1)) linesBefore++;
        text = text.slice(cut);
        from = to - cut;
      }
      if (last) return { why: '' };
    }
  } catch { return { why: 'unreadable' }; } finally { if (fd !== undefined) fs.closeSync(fd); }
}

function load(ctx, store, rel) {
  const root = path.resolve(ctx.repo);
  const full = path.resolve(root, rel);
  if (full !== root && !full.startsWith(root + path.sep)) return { why: 'outside the project' };
  let stat;
  try { stat = fs.lstatSync(full); } catch { return { why: 'unreadable' }; }
  if (!stat.isFile()) return { why: 'not a regular file' };
  // A large data file reads as empty: there is nothing in it to judge.
  if (stat.size > MAX_FILE_BYTES) return isData(ctx.repo, full, rel, stat.size) ? { text: '' } : { why: 'larger than 1 MiB' };
  if (store.used + stat.size > MAX_TOTAL_BYTES) return { why: 'run read budget spent' };
  let text;
  try { text = decodeText(fs.readFileSync(full)); } catch { return { why: 'unreadable' }; }
  store.used += stat.size;
  if (text !== null) return { text };
  if (isData(ctx.repo, full, rel, stat.size)) return { text: '' };
  store.lost.set(rel, 'not text in an encoding VSG can read; save it as UTF-8');
  return { why: 'not readable as text' };
}

/**
 * Reads one project file as text (UTF-8 or UTF-16, byte order mark removed). Returns the text, or null when the file is missing, not a
 * regular file, a link, outside the project root, not readable as text, larger than 1 MiB, or when the run's 64 MiB budget is spent.
 * Every refusal is remembered (see skippedReads). A large or binary data file (JSON, CSV, images, bundles) reads as ''.
 */
export function readText(ctx, rel) {
  tick(rel);
  const store = storeOf(ctx);
  let result = store.results.get(rel);
  if (!result) {
    result = load(ctx, store, rel);
    store.results.set(rel, result);
    if (result.why) store.skipped.push({ file: rel, why: result.why });
  }
  // who was refused which file: a check's coverage entry names them (core/pipeline.mjs)
  if (result.why) store.onRefused?.(rel, result.why);
  return result.why ? null : result.text;
}

/** The same read for code that has the project path but no ctx. It shares the run's cache when a run is under way. */
export const readProjectText = (repo, rel) => readText({ repo, reads: primedScope(repo)?.reads }, rel);

/** Files this run refused to read, for a check's evidence and its "degraded" reason: [{ file, why }]. */
export const skippedReads = (ctx) => [...storeOf(ctx).skipped];
