// The sibling of a listed address: the same address with the record id replaced by a random one of the same shape. What a route
// answers for it is that route's standard text (a refusal page, a footer, a support address), not anyone's record
// (docs/live-contract.md, section 5).
import crypto from 'node:crypto';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Digits, or letters, digits, "-" and "_" with at least one digit. "v1" is a version, not an id. */
export const looksLikeId = (s) => UUID.test(s) || (/^[A-Za-z0-9_-]+$/.test(s) && /\d/.test(s) && !/^v\d+$/i.test(s));

const decoded = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
const pick = (letters) => letters[crypto.randomInt(letters.length)];

/** A random value with the length and character classes of `id`. A leading "inv_" or "usr-" is kept: a route may require it. */
export function sameShape(id) {
  if (UUID.test(id)) return crypto.randomUUID();
  const prefix = /^[A-Za-z]+[_-](?=.*\d)/.exec(id)?.[0] ?? '';
  const rest = id.slice(prefix.length);
  const hex = !/[g-z]/i.test(rest);
  let out = id;
  while (out === id) {
    out = prefix + [...rest].map((c) => (/\d/.test(c) ? pick('0123456789') : /[a-z]/.test(c) ? pick(hex ? 'abcdef' : 'abcdefghijklmnopqrstuvwxyz')
      : /[A-Z]/.test(c) ? pick(hex ? 'ABCDEF' : 'ABCDEFGHIJKLMNOPQRSTUVWXYZ') : c)).join('');
    if (!/[A-Za-z0-9]/.test(rest)) return null;
  }
  return out;
}

/**
 * The sibling of a path on the site, or null when no id can be found in it. `given` is the id the list names for the entry.
 * Path segments are looked at before query values, and the last one that looks like an id is taken.
 */
export function siblingOf(path, given = null) {
  const at = path.indexOf('?');
  const segments = (at < 0 ? path : path.slice(0, at)).split('/');
  const query = at < 0 ? [] : path.slice(at + 1).split('&').map((kv) => (kv.includes('=') ? [kv.slice(0, kv.indexOf('=') + 1), kv.slice(kv.indexOf('=') + 1)] : ['', kv]));
  const isId = given === null ? looksLikeId : (s) => s === given;
  const inPath = segments.findLastIndex((s) => isId(decoded(s)));
  const inQuery = inPath < 0 ? query.findLastIndex(([, v]) => isId(decoded(v))) : -1;
  if (inPath < 0 && inQuery < 0) return null;
  const other = sameShape(decoded(inPath < 0 ? query[inQuery][1] : segments[inPath]));
  if (other === null) return null;
  if (inPath < 0) query[inQuery][1] = encodeURIComponent(other);
  else segments[inPath] = encodeURIComponent(other);
  return `${segments.join('/')}${at < 0 ? '' : `?${query.map((kv) => kv.join('')).join('&')}`}`;
}
