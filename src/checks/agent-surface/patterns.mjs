// Shared helpers of the agent-surface check: the download-or-decode-then-run predicate, JSONC parsing, line lookup, short hashes.
import crypto from 'node:crypto';
import { analyzeScript } from './shell.mjs';

/** Returns { via: 'download' | 'decode' } when the text fetches or decodes content and runs it, otherwise null. */
export function fetchAndRun(text) {
  const hit = analyzeScript(text).hits.find((h) => h.type !== 'secret');
  return hit ? { via: hit.type } : null;
}

/** JSON with comments and trailing commas (VS Code and devcontainer files). Returns undefined when unparseable. */
export function parseJsonc(text) {
  const src = String(text).replace(/^\uFEFF/, '');
  try { return JSON.parse(src); } catch { /* fall through to the tolerant pass */ }
  let out = '';
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== '"') j += src[j] === '\\' ? 2 : 1;
      out += src.slice(i, j + 1);
      i = j;
    } else if (c === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i++;
      out += '\n';
    } else if (c === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      i = end < 0 ? src.length : end + 1;
    } else out += c;
  }
  try { return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1')); } catch { return undefined; }
}

/** Line number (1-based) of the first occurrence of needle at or after `from`, or 1. */
export function lineOf(text, needle, from = 0) {
  const at = needle ? text.indexOf(needle, from) : -1;
  return at < 0 ? 1 : lineAt(text, at);
}

export function lineAt(text, idx) {
  let n = 1;
  for (let i = text.indexOf('\n'); i >= 0 && i < idx; i = text.indexOf('\n', i + 1)) n++;
  return n;
}

export const clip = (s, n = 200) => { const t = String(s).replace(/\s+/g, ' ').trim(); return t.length > n ? `${t.slice(0, n)}...` : t; };

/** A short, stable name for a piece of text: letter case, spacing and line wrapping do not change it. */
export const shortHash = (s) => crypto.createHash('sha256').update(String(s).replace(/\s+/g, ' ').trim().toLowerCase()).digest('hex').slice(0, 10);

/** A name taken from the project, fit to stand in a title or an advice sentence only when it is a plain name. */
export const plainName = (s, fallback = '(unusual name)') => (/^[@A-Za-z0-9._:/-]{1,60}$/.test(String(s)) ? String(s) : fallback);

export const RULE_TEXT = {
  download: 'downloads content and runs it',
  decode: 'decodes hidden content and runs it',
  secret: 'reads credentials and sends them away',
};
