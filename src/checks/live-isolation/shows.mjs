// Does the answer at an account's "own" address show a record of the other account? (docs/live-contract.md, section 5). Judged record
// by record, so that a list holding everyone's records is not mistaken for details the two accounts share.
import { looksLikeId } from './sibling.mjs';

const decoded = (s) => { try { return decodeURIComponent(s); } catch { return s; } };

/** The record id an address asks for, or null: the last path part, else the last query value, that looks like an id. */
export function addressId(path, given = null) {
  if (given) return given;
  const [before, query = ''] = path.split('?');
  const found = before.split('/').map(decoded).findLast((s) => s.length >= 4 && looksLikeId(s))
    ?? query.split('&').map((kv) => decoded(kv.slice(kv.indexOf('=') + 1))).findLast((s) => s.length >= 4 && looksLikeId(s));
  return found ?? null;
}

const same = (a, b) => a.toLowerCase() === b.toLowerCase();

/**
 * 'leak' when a record in the answer holds an id or email of the owner together with another distinctive value, or the answer holds
 * every value of the owner's record. 'unsure' when a record that says of nobody whose it is holds two or more values that name the
 * owner. null otherwise: an id or email on its own, without a record around it, is handled by the shared-data rule.
 * `owner` is { values: Map(value -> { identifying }), ids: Set }.
 */
export function showsRecordOf(record, owner) {
  const values = [...owner.values.keys()];
  const names = (v) => owner.values.get(v).identifying;
  if (values.length >= 2 && values.some(names) && record.holds(values).length === values.length) return 'leak';
  const ids = [...owner.ids];
  let unsure = false;
  for (const one of record.records()) {
    // a page or text taken as one piece is a single record only when it names nobody else
    if (one.whole && [...one.ids].some((email) => !ids.some((id) => same(id, email)))) continue;
    const anchors = ids.filter((id) => one.has(id));
    const found = values.filter((v) => one.has(v));
    if (anchors.length && found.some((v) => !anchors.some((id) => same(id, v)))) return 'leak';
    if (!anchors.length && !one.named && !one.whole && found.filter(names).length >= 2) unsure = true;
  }
  return unsure ? 'unsure' : null;
}

/**
 * For "Fixed": what account A was given is shown to be A's own record, not merely a page that differs from a made-up address. It holds
 * two or more distinctive values and one of these: the id the address asks for, a record id of its own, a sign-in id or email of
 * account A, or an email address, phone number or bank account number that is not a service address.
 */
export function shownToBeOwners(a, values, path, id, accountIds) {
  if (!values || values.size < 2) return false;
  const asked = addressId(path, id);
  if (asked && a.record.has(asked)) return true;
  if ([...accountIds].some((v) => a.record.has(v))) return true;
  if (a.record.ownIds().size) return true;
  return [...values.keys()].some((v) => /^\+?[\d ().\/-]{8,}$/.test(v) && v.replace(/\D/g, '').length >= 8 || /^[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}/.test(v));
}
