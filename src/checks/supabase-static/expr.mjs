// What a policy condition says: literally true, "any signed-in user", or something that names the caller.
import { P, W, isName, parenPairs, render } from './tokenizer.mjs';

/** Outer parentheses removed. */
export function stripParens(toks) {
  let t = toks ?? [];
  let lead = 0;
  while (P(t[lead], '(')) lead++;
  if (!lead) return t;
  const match = parenPairs(t);
  let k = 0;
  while (k < lead && match.get(k) === t.length - 1 - k) k++;
  return t.slice(k, t.length - k);
}

/** true, (true) or 1 = 1. */
export function isTrueExpr(toks) {
  const t = stripParens(toks);
  if (t.length === 1) return W(t[0], 'true');
  return t.length === 3 && t[0].k === 'n' && t[0].v === '1' && P(t[1], '=') && t[2].k === 'n' && t[2].v === '1';
}

/** Splits at "and" and "or" outside parentheses, recursively, into single conditions. */
function atoms(toks, depth = 0) {
  if (depth > 50) return [toks];
  const t = stripParens(toks);
  const parts = [[]];
  let level = 0;
  for (const x of t) {
    if (P(x, '(')) level++;
    else if (P(x, ')')) level--;
    if (level === 0 && (W(x, 'and') || W(x, 'or'))) parts.push([]); else parts[parts.length - 1].push(x);
  }
  return parts.length === 1 ? [t] : parts.flatMap((p) => atoms(p, depth + 1));
}

/** One condition in canonical text: casts removed and (select auth.uid()) written as auth.uid(). */
function canonical(toks) {
  let s = render(toks).toLowerCase();
  s = s.replace(/::\s?[a-z_]+(?: varying)?/g, '');
  s = s.replace(/\(\s?select (auth\.(?:uid|role|jwt)\(\))(?: as [a-z_]+)?\s?\)/g, '$1');
  s = s.replace(/\s+/g, '');
  while (s.includes('((')) {
    const next = s.replace(/\((auth\.(?:uid|role|jwt)\(\))\)/g, '$1');
    if (next === s) break;
    s = next;
  }
  return s.replace(/^\((auth\.(?:uid|role|jwt)\(\))\)/, '$1');
}

const SIGNED_IN = new Set([
  "auth.role()='authenticated'", "'authenticated'=auth.role()", 'auth.uid()isnotnull', "auth.jwt()->>'role'='authenticated'",
]);

/** The condition only asks "is somebody signed in", not who. */
export function isSignedInOnly(toks) {
  if (!toks?.length || toks.length > 200) return false;
  const list = atoms(toks).map(canonical);
  return list.some((a) => SIGNED_IN.has(a)) && list.every((a) => SIGNED_IN.has(a) || a === 'true');
}

/** True when the tokens name the caller directly: auth.uid(), auth.jwt(), auth.email() or a request.jwt setting. */
export function namesCaller(toks) {
  return toks.some((x, i) => (W(x, 'auth') && P(toks[i + 1], '.') && isName(toks[i + 2]) && ['uid', 'jwt', 'email'].includes(toks[i + 2].v) && P(toks[i + 3], '('))
    || (W(x, 'current_setting') && P(toks[i + 1], '(') && toks[i + 2]?.k === 's' && toks[i + 2].v.startsWith('request.jwt')));
}

// Words that may stand before "(" without being a function of the project.
const NOT_CALLS = new Set(('all and any array as between both by case cast check coalesce collate concat count current_setting current_user date_part date_trunc distinct '
  + 'else end except exists extract false filter from greatest group having if ilike in intersect into is join lateral least left length like limit lower '
  + 'max min not now null nullif offset on only or order over overlay partition position right row select session_user similar some substring sum then to '
  + 'trim true union unnest upper using values when where window with char_length array_agg array_length array_position string_to_array split_part regexp_replace '
  + 'replace starts_with abs ceil floor round random avg bool_and bool_or json_build_object jsonb_build_object jsonb_array_elements_text jsonb_array_elements '
  + 'jsonb_exists to_jsonb to_json to_char to_date to_timestamp age date_bin generate_series gen_random_uuid uuid_generate_v4 numeric varchar char decimal '
  + 'timestamp timestamptz interval text uuid int integer bigint boolean date time version').split(' '));
const BUILTIN_SCHEMAS = new Set(['pg_catalog', 'auth', 'storage', 'extensions', 'vault', 'net']);

/** Function calls in the tokens as { schema, name }, skipping SQL keywords and built-in functions. */
export function callsIn(toks) {
  const out = [];
  for (let i = 0; i + 1 < toks.length; i++) {
    if (!isName(toks[i]) || !P(toks[i + 1], '(')) continue;
    const qualified = P(toks[i - 1], '.') && isName(toks[i - 2]);
    const schema = qualified ? toks[i - 2].v : 'public';
    if (qualified ? BUILTIN_SCHEMAS.has(schema) : toks[i].k === 'w' && NOT_CALLS.has(toks[i].v)) continue;
    out.push({ schema, name: toks[i].v });
  }
  return out;
}

// ---- who a condition lets through ----
// 'everyone' (visitors too), 'signed-in' (every signed-in user, every row), 'metadata' (decided by user_metadata, which each user
// can edit), 'never', or 'other' (depends on the row or the caller, so it is judged elsewhere).

/** Splits at one word ("and" or "or") outside parentheses. */
function splitAt(toks, word) {
  const parts = [[]];
  let level = 0;
  for (const x of toks) {
    if (P(x, '(')) level++;
    else if (P(x, ')')) level--;
    if (level === 0 && W(x, word)) parts.push([]); else parts[parts.length - 1].push(x);
  }
  return parts;
}

const AUTH_CALL = /^auth\.(?:uid|role|jwt)\(\)/;
/** A literal, a column name or an auth call: comparing one of these with itself is always true when it has a value. */
const SIMPLE = /^(?:'[^']*'|\d+|true|false|[a-z_][\w$]*(?:\.[a-z_][\w$]*)*|auth\.(?:uid|role|jwt)\(\))$/;
/** Columns that are filled in on every row, so "is not null" lets every row through. */
const ALWAYS_FILLED = new Set(['id', 'user_id', 'owner_id', 'author_id', 'created_by', 'profile_id', 'account_id', 'member_id', 'customer_id', 'uid',
  'org_id', 'organization_id', 'team_id', 'workspace_id', 'tenant_id', 'company_id', 'clinic_id', 'project_id']);
const ROLE_CALL = "(?:auth\\.role\\(\\)|\\(*(?:select)?\\(*auth\\.jwt\\(\\)->>'role'\\)*)";
const ROLE_EQ = new RegExp(`^(?:${ROLE_CALL}='(\\w+)'|'(\\w+)'=${ROLE_CALL})$`);
const ROLE_IN = new RegExp(`^${ROLE_CALL}(?:in\\(|=any\\(array\\[)((?:'\\w+',?)+)\\]?\\)$`);

const roleAudience = (roles) => (roles.includes('anon') ? 'everyone' : roles.includes('authenticated') ? 'signed-in' : roles.every((r) => r === 'service_role') ? 'never' : 'other');

function atomReach(toks) {
  const s = canonical(toks);
  if (s === 'true' || s === "'t'") return 'everyone';
  if (s === 'false') return 'never';
  if (/(?:raw_)?user_meta_?data/.test(s) && !s.includes('app_meta')) return 'metadata';
  const sides = s.split('=');
  if (sides.length === 2 && sides[0] === sides[1] && SIMPLE.test(sides[0])) return AUTH_CALL.test(sides[0]) && sides[0] !== 'auth.role()' ? 'signed-in' : 'everyone';
  const filled = /^(?:[a-z_][\w$]*\.)*([a-z_]+)isnotnull$/.exec(s);
  if (filled && ALWAYS_FILLED.has(filled[1])) return 'everyone';
  if (s === 'auth.uid()isnotnull') return 'signed-in';
  // the public key is itself a token with a role, so these hold for visitors too
  if (s === 'auth.jwt()isnotnull' || s === 'auth.role()isnotnull') return 'everyone';
  const eq = ROLE_EQ.exec(s);
  if (eq) return roleAudience([eq[1] ?? eq[2]]);
  const any = ROLE_IN.exec(s);
  if (any) return roleAudience([...any[1].matchAll(/\w+/g)].map((m) => m[0]));
  return 'other';
}

/** Who the whole condition lets through (see above). */
export function reach(toks, depth = 0) {
  if (!toks?.length) return 'other';
  if (depth > 40 || toks.length > 2000) return 'other';
  const t = stripParens(toks);
  if (!t.length) return 'other';
  // "case ... end" and "between x and y" hold "and"/"or" that do not join two conditions
  if (t.some((x) => W(x, 'case') || W(x, 'between'))) return 'other';
  const or = splitAt(t, 'or');
  if (or.length > 1) {
    const all = or.map((p) => reach(p, depth + 1));
    return ['everyone', 'metadata', 'signed-in'].find((v) => all.includes(v)) ?? (all.every((v) => v === 'never') ? 'never' : 'other');
  }
  const and = splitAt(t, 'and');
  if (and.length > 1) {
    const all = and.map((p) => reach(p, depth + 1));
    if (all.includes('never')) return 'never';
    if (all.includes('other')) return 'other';
    return ['metadata', 'signed-in'].find((v) => all.includes(v)) ?? 'everyone';
  }
  if (W(t[0], 'not')) {
    const inner = reach(t.slice(1), depth + 1);
    return inner === 'never' ? 'everyone' : inner === 'everyone' ? 'never' : 'other';
  }
  // (select <condition> [as name])
  if (W(t[0], 'select') && !t.some((x) => W(x, 'from') || W(x, 'where'))) {
    const end = t.findIndex((x) => W(x, 'as'));
    return reach(t.slice(1, end === -1 ? t.length : end), depth + 1);
  }
  return atomReach(t);
}

/**
 * For a storage.objects condition that only picks a bucket: { buckets, who } where who is 'everyone' or 'signed-in'. null when the
 * condition also limits the files in another way (owner, folder, a function).
 */
export function bucketOnly(toks, depth = 0) {
  if (!toks?.length || depth > 20 || toks.length > 500) return null;
  const t = stripParens(toks);
  const or = splitAt(t, 'or');
  if (or.length > 1) {
    const all = or.map((p) => bucketOnly(p, depth + 1)).filter(Boolean);
    return all.length ? { buckets: all.flatMap((a) => a.buckets), who: all.some((a) => a.who === 'everyone') ? 'everyone' : 'signed-in' } : null;
  }
  const buckets = [];
  let who = 'everyone';
  for (const part of splitAt(t, 'and')) {
    const s = canonical(stripParens(part));
    const eq = /^\(?(?:objects\.)?bucket_id\)?=\(?'([^']*)'\)?$/.exec(s);
    const list = /^\(?(?:objects\.)?bucket_id\)?(?:in\(|=any\(\(?array\[)((?:'[^']*',?)+)\]?\)*$/.exec(s);
    if (eq) buckets.push(eq[1]);
    else if (list) buckets.push(...[...list[1].matchAll(/'([^']*)'/g)].map((m) => m[1]));
    else {
      const r = reach(part);
      if (r === 'signed-in') who = 'signed-in';
      else if (r !== 'everyone') return null;
    }
  }
  return buckets.length ? { buckets, who } : null;
}
