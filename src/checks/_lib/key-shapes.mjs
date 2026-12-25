// Fixed key shapes for the providers in docs/checks/secret-keys.md, shared by the in-house secret checks.
// Pure functions over text. No detector returns a key: a hit carries the fixed prefix, the length and where it starts.
// Every scan is linear: a regular expression only finds the fixed prefix, the rest is read character by character, and a prefix in the
// middle of a longer run of key characters is not a start, so no run is read twice.
import { isLocalHost, isPlaceholderValue, isSupabaseDemoJwt, jwtClaims, supabasePublicKeyKind } from './secrets.mjs';

// ---- character classes ----
const classOf = (chars) => {
  const t = new Uint8Array(128);
  for (const c of chars) t[c.charCodeAt(0)] = 1;
  return t;
};
const DIGITS = '0123456789';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const ALNUM = classOf(UPPER + LOWER + DIGITS);
const WORD = classOf(`${UPPER}${LOWER}${DIGITS}_`);
const URLSAFE = classOf(`${UPPER}${LOWER}${DIGITS}_-`);
const CAPS = classOf(UPPER + DIGITS);
const isIn = (set, code) => code < 128 && set[code] === 1;

/** Index just past the run of `set` characters that starts at `from`. */
function runEnd(text, from, set) {
  let i = from;
  while (i < text.length && isIn(set, text.charCodeAt(i))) i++;
  return i;
}

// no provider's key is longer: a longer run is other data, and judging it at every prefix inside it would not stay linear
const MAX_KEY = 512;
/** runEnd for positions that only move forward: a run already walked is not walked again. */
function runsOf(text, set) {
  let from = 0;
  let end = -1;
  return (at) => {
    if (at < from || at > end) { from = at; end = runEnd(text, at, set); }
    return end;
  };
}

/** True when a key may start at `at`: the character before it is not part of a longer word. A written "\n" or "\t" counts as a break. */
function startsAt(text, at, set) {
  if (at === 0 || !isIn(set, text.charCodeAt(at - 1))) return true;
  return at >= 2 && text[at - 2] === '\\' && (text[at - 1] === 'n' || text[at - 1] === 'r' || text[at - 1] === 't');
}

/** (position) => its 1-based line. The line breaks are found once: a minified file has one very long line and many hits. */
function lineCounter(text) {
  const breaks = [];
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) breaks.push(i);
  return (at) => {
    let low = 0;
    let high = breaks.length;
    while (low < high) {
      const mid = (low + high) >> 1;
      if (breaks[mid] < at) low = mid + 1; else high = mid;
    }
    return low + 1;
  };
}

// ---- placeholders (spec: docs/checks/secret-keys.md) ----
// A generated key body is random, so no single short word in it says anything: about one real key in 180 holds "test" or "xxxx" by
// chance. A body is a stand-in only when it is visibly written by a person: mostly made of words and filler, nothing but letters of one
// case, or one long word such as EXAMPLE anywhere in it (seven letters or more cannot be expected by chance).
const LONG_WORDS = ['placeholder', 'samplekey', 'replaceme', 'changeme', 'redacted', 'example'];
const WORDS = [...LONG_WORDS, 'replace', 'change', 'sample', 'secret', 'insert', 'stripe', 'openai', 'anthropic', 'supabase', 'github', 'webhook',
  'token', 'value', 'paste', 'dummy', 'testing', 'fake', 'test', 'here', 'your', 'youre', 'this', 'real', 'todo', 'mine', 'goes', 'live', 'proj',
  'api03', 'demo', 'mock', 'key', 'api', 'the', 'not', 'new', 'add', 'put', 'aws'].sort((a, b) => b.length - a.length);

/** How many characters of a key body are not accounted for by placeholder words, separators, repeats or counting runs. */
function unexplained(v) {
  const lower = v.toLowerCase();
  const seen = new Uint8Array(v.length);
  for (const word of WORDS) {
    for (let i = lower.indexOf(word); i >= 0; i = lower.indexOf(word, i + 1)) seen.fill(1, i, i + word.length);
  }
  for (let i = 0; i < v.length;) {
    // a run of one character (xxxx, 0000) or one counting up (1234, abcd)
    let same = i + 1;
    while (same < v.length && lower[same] === lower[i]) same++;
    let up = i + 1;
    while (up < v.length && lower.charCodeAt(up) === lower.charCodeAt(up - 1) + 1) up++;
    const end = Math.max(same, up);
    if (end - i >= 4) seen.fill(1, i, end);
    i = end - i >= 4 ? end : i + 1;
  }
  let left = 0;
  for (let i = 0; i < v.length; i++) if (!seen[i] && !'-_.*'.includes(v[i])) left++;
  return left;
}

/** True when a key's variable part is visibly not a real key. */
export function isPlaceholderPart(part) {
  const v = String(part);
  if (!v) return true;
  const lower = v.toLowerCase();
  if (LONG_WORDS.some((w) => lower.includes(w))) return true;
  // "fake" or "dummy" as the very first characters is a person's mark; a generated body starts that way about once in a million
  if (/^(?:fake|dummy)/i.test(v)) return true;
  if (/(.)\1{7}/.test(v)) return true;
  // one short unit written over and over, such as abc123abc123
  for (let p = 1; p <= (/^[0-9]+$/.test(v) ? 10 : 6) && p * 3 <= v.length; p++) {
    let i = p;
    while (i < v.length && v[i] === v[i - p]) i++;
    if (i === v.length) return true;
  }
  // random text of this length practically never comes out as letters of one case only
  if (v.length >= 20 && (/^[a-z_.-]+$/.test(v) || /^[A-Z_.-]+$/.test(v))) return true;
  return unexplained(v) <= Math.max(3, Math.floor(v.length * 0.2));
}

/** True for a file whose values are examples by its name (.env.example, config.sample). */
export const isExampleFile = (file) => /\.(?:example|sample|template)$/i.test(String(file));

// ---- the shape table ----
// One table for both secret checks. `file` is the body length that counts when the key is found somewhere in a file (null: files are
// not searched for it, because secret-keys does not report that kind); `value` the length when it is a setting's value or a word of one.
const SHAPES = [
  { kind: 'supabase-secret', provider: 'supabase', suffix: 'supabase-secret', label: 'a Supabase secret key', prefix: 'sb_secret_', set: URLSAFE, chars: '[A-Za-z0-9_-]', file: [20], value: [8] },
  { kind: 'stripe-live-secret', provider: 'stripe', suffix: 'stripe', label: 'a Stripe live secret key', prefix: 'sk_live_', set: ALNUM, chars: '[A-Za-z0-9]', file: [24], value: [8] },
  { kind: 'stripe-live-restricted', provider: 'stripe', suffix: 'stripe', label: 'a Stripe live restricted key', prefix: 'rk_live_', set: ALNUM, chars: '[A-Za-z0-9]', file: [24], value: [8] },
  { kind: 'stripe-test-secret', provider: 'stripe', label: 'a Stripe test secret key', prefix: '(?:sk|rk)_test_', chars: '[A-Za-z0-9]', file: null, value: [8] },
  { kind: 'stripe-webhook-secret', provider: 'stripe', suffix: 'stripe', label: 'a Stripe webhook signing secret', prefix: 'whsec_', set: ALNUM, chars: '[A-Za-z0-9]', file: [32], value: [16] },
  { kind: 'anthropic-key', provider: 'anthropic', suffix: 'anthropic', label: 'an Anthropic key', prefix: 'sk-ant-', set: URLSAFE, chars: '[A-Za-z0-9_-]', file: [80], value: [16] },
  { kind: 'openai-key', provider: 'openai', suffix: 'openai', label: 'an OpenAI key', prefix: 'sk-(?:proj|svcacct|admin)-', set: URLSAFE, chars: '[A-Za-z0-9_-]', file: [40], value: [20] },
  // older keys, and other services that use the same prefix: letters and digits only, so a CSS class "sk-chase-dot" is not one
  { kind: 'openai-key', provider: 'openai', label: 'an OpenAI key', prefix: 'sk-', chars: '[A-Za-z0-9]', file: null, value: [20] },
  { kind: 'aws-access-key-id', provider: 'aws', label: 'an AWS access key ID', prefix: '(?:AKIA|ASIA)', chars: '[A-Z0-9]', file: null, value: [16, 16] },
  { kind: 'github-token', provider: 'github', suffix: 'github', label: 'a GitHub token', prefix: 'gh[pousr]_', set: ALNUM, chars: '[A-Za-z0-9]', file: [36, 36], value: [20] },
  { kind: 'github-token', provider: 'github', suffix: 'github', label: 'a GitHub token', prefix: 'github_pat_', set: WORD, chars: '[A-Za-z0-9_]', file: [82, 82], value: [20] },
  { kind: 'slack-token', provider: 'slack', label: 'a Slack token', prefix: 'xox[a-z]-', chars: '[A-Za-z0-9-]', file: null, value: [10] },
  { kind: 'slack-webhook', provider: 'slack', label: 'a Slack webhook address', prefix: 'https://hooks\\.slack\\.com/services/', chars: '[A-Za-z0-9/]', file: null, value: [20] },
];

// ---- detectors over a whole file ----
/** Runs `prefix` (a global regex) over text and lets `read` decide each start. */
function scan(text, prefix, boundary, read) {
  const out = [];
  for (const m of text.matchAll(prefix)) {
    if (!startsAt(text, m.index, boundary)) continue;
    const hit = read(m[0], m.index);
    if (hit) out.push(hit);
  }
  return out;
}
const hitOf = (provider, ruleSuffix, index, prefix, length, variable) => ({ provider, ruleSuffix, index, prefix, length, placeholder: isPlaceholderPart(variable) });

/** Every table shape of one provider that files are searched for. */
function fromTable(text, provider) {
  return SHAPES.filter((s) => s.provider === provider && s.file).flatMap((s) => {
    const runEndAt = runsOf(text, s.set);
    return scan(text, new RegExp(s.prefix, 'g'), ALNUM, (prefix, at) => {
    const end = runEndAt(at + prefix.length);
    const n = end - at - prefix.length;
    return n >= s.file[0] && n <= (s.file[1] ?? MAX_KEY) ? hitOf(provider, s.suffix, at, prefix, end - at, text.slice(at + prefix.length, end)) : null;
  });
  }).sort((a, b) => a.index - b.index);
}

export const stripeKeys = (text) => fromTable(text, 'stripe');
export const anthropicKeys = (text) => fromTable(text, 'anthropic');
export const githubKeys = (text) => fromTable(text, 'github');
export const supabaseSecretKeys = (text) => fromTable(text, 'supabase');

export function openaiKeys(text) {
  const legacy = scan(text, /sk-/g, URLSAFE, (_prefix, at) => {
    // the older form: 20 letters and digits, a fixed marker, 20 more
    const end = runEnd(text, at + 3, ALNUM);
    if (end - at - 3 !== 48 || !text.startsWith('T3BlbkFJ', at + 23) || (end < text.length && isIn(URLSAFE, text.charCodeAt(end)))) return null;
    return hitOf('openai', 'openai', at, 'sk-', end - at, text.slice(at + 3, at + 23) + text.slice(at + 31, end));
  });
  return [...fromTable(text, 'openai'), ...legacy].sort((a, b) => a.index - b.index);
}

const AWS_LINES = 5;
const AWS_CHARS = 1000; // keeps "within 5 lines" meaningful in a minified bundle, where one line is the whole file

/** Where 40-character secrets that could belong to an AWS key id start. A git commit id (lower case hex) does not qualify. */
function awsSecretStarts(text) {
  const out = [];
  for (const m of text.matchAll(/[A-Za-z0-9/+]+/g)) {
    const v = m[0];
    if (v.length !== 40 || text[m.index + 40] === '=' || !/[a-z]/.test(v) || !/[A-Z]/.test(v) || !/[0-9/+]/.test(v)) continue;
    // a stand-in is left out only when it says so plainly: the words inside a 40-character value are not otherwise judged
    if (!/EXAMPLE|PLACEHOLDER|REDACTED|CHANGEME|REPLACEME/i.test(v) && !/(.)\1{7}/.test(v)) out.push(m.index);
  }
  return out;
}

/** AWS access key ids. Each hit says whether a matching secret sits near it (`secretNearby`). */
export function awsKeys(text) {
  const hits = scan(text, /AKIA|ASIA/g, ALNUM, (prefix, at) => {
    const end = runEnd(text, at + 4, CAPS);
    return end - at - 4 === 16 && !isIn(ALNUM, text.charCodeAt(end) || 0) ? hitOf('aws', 'aws', at, prefix, 20, text.slice(at + 4, end)) : null;
  });
  if (!hits.length) return hits;
  const secrets = awsSecretStarts(text);
  const lineOf = lineCounter(text);
  let next = 0; // both lists are in text order
  for (const h of hits) {
    while (next < secrets.length && secrets[next] < h.index) next++;
    const near = (at) => at !== undefined && Math.abs(at - h.index) <= AWS_CHARS && Math.abs(lineOf(at) - lineOf(h.index)) <= AWS_LINES;
    h.secretNearby = near(secrets[next - 1]) || near(secrets[next]);
  }
  return hits;
}

const PEM_MAX = 20_000;
const PEM_LINE = /^[A-Za-z0-9+/=]{16,}$/;
// the shortest private key, an Ed25519 one, is 64 base64 characters
const PEM_MIN = 48;
const PEM_HEADER = /(?:Proc-Type|DEK-Info|Version|Comment|Charset|MessageID|Hash):[^\n\\"'\x60]*/g;

/**
 * A private key block of any kind (RSA, EC, Ed25519, OpenSSH, PGP). The body may be on several lines, on one line, or split by spaces;
 * line breaks may be real or written as "\n" inside a string. A body shorter than five lines also needs its END line.
 */
export function privateKeys(text) {
  const out = [];
  for (const m of text.matchAll(/-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/g)) {
    const from = m.index + m[0].length;
    let stop = text.indexOf('-----', from);
    if (stop < 0 || stop - from > PEM_MAX) stop = Math.min(text.length, from + PEM_MAX);
    // headers are blanked, not removed, so that positions stay true
    const block = text.slice(from, stop).replace(PEM_HEADER, (h) => ' '.repeat(h.length));
    const body = [];
    let end = 0;
    const separator = /(?:\\r|\\n|\s)+/g;
    let at = 0;
    while (at <= block.length) {
      separator.lastIndex = at;
      const br = separator.exec(block);
      const lineEnd = br ? br.index : block.length;
      const line = block.slice(at, lineEnd).replace(/^["'\x60+,]+|["'\x60+,;\\)]+$/g, '');
      if (PEM_LINE.test(line)) { body.push(line); end = lineEnd; }
      else if (body.length) {
        // a short last line still belongs to the key
        if (/^[A-Za-z0-9+/=]{1,15}$/.test(line)) { body.push(line); end = lineEnd; }
        break;
      } else if (line) break;
      if (!br) break;
      at = br.index + br[0].length;
    }
    const joined = body.join('');
    if (joined.length < PEM_MIN || (body.length < 5 && !text.startsWith('-----END', stop))) continue;
    // no word test: the body of a real key holds any four letters sooner or later
    out.push({ provider: 'pem', ruleSuffix: 'private-key', index: m.index, prefix: m[0], length: from + end - m.index, placeholder: new Set(joined).size < 10 });
  }
  return out;
}

const SERVICE_ROLE_CLAIM = /"role"\s*:\s*"service_role"/;

/** Supabase service-role tokens: a JWT whose payload says role service_role. Anon tokens are public and are not hits. */
export function supabaseServiceRoleKeys(text) {
  return scan(text, /eyJ/g, URLSAFE, (_prefix, at) => {
    const headerEnd = runEnd(text, at, URLSAFE);
    if (text[headerEnd] !== '.' || !text.startsWith('eyJ', headerEnd + 1)) return null;
    const payloadEnd = runEnd(text, headerEnd + 1, URLSAFE);
    if (text[payloadEnd] !== '.' || payloadEnd - headerEnd > 8192) return null;
    const end = runEnd(text, payloadEnd + 1, URLSAFE);
    if (end - payloadEnd - 1 < 10) return null;
    // cheap look first: only a payload that states the role is parsed (parsing junk is slow and a file can be full of it)
    if (!SERVICE_ROLE_CLAIM.test(Buffer.from(text.slice(headerEnd + 1, payloadEnd), 'base64url').toString('utf8'))) return null;
    const header = Buffer.from(text.slice(at, headerEnd), 'base64url').toString('utf8');
    if (header[0] !== '{' || header.at(-1) !== '}') return null;
    const token = text.slice(at, end);
    if (jwtClaims(token)?.role !== 'service_role') return null;
    const hit = hitOf('supabase', 'supabase-service-role', at, 'eyJ', end - at, text.slice(payloadEnd + 1, end));
    // the public key of every local Supabase development stack unlocks nothing real
    hit.placeholder ||= isSupabaseDemoJwt(token);
    return hit;
  });
}

// ---- whole-file scan ----
/** Cheap look before the detailed ones: most files hold none of these. */
const ANY_PREFIX = /sk_live_|rk_live_|whsec_|sb_secret_|sk-|AKIA|ASIA|gh[pousr]_|github_pat_|PRIVATE KEY(?: BLOCK)?-----|eyJ/;

/**
 * Every key in `text`, in order: [{ provider, ruleSuffix, index, line, prefix, length }], plus `secretNearby` for AWS ids.
 * Placeholders are left out unless `all` is set, and then carry `placeholder: true`.
 */
export function findKeys(text, { all = false } = {}) {
  const s = String(text);
  if (!ANY_PREFIX.test(s)) return [];
  const hits = [supabaseServiceRoleKeys, supabaseSecretKeys, stripeKeys, openaiKeys, anthropicKeys, awsKeys, githubKeys, privateKeys]
    .flatMap((detect) => detect(s))
    .filter((h) => all || !h.placeholder)
    .sort((a, b) => a.index - b.index);
  if (!hits.length) return [];
  const lineOf = lineCounter(s);
  return hits.map(({ placeholder, ...h }) => ({ ...h, line: lineOf(h.index), ...(all ? { placeholder } : {}) }));
}

// ---- one value ----
const WHOLE_FORMS = SHAPES.map((s) => ({ ...s, re: new RegExp(`^${s.prefix}(${s.chars}{${s.value[0]},${s.value[1] ?? ''}})$`) }));
// forms that are written as a placeholder in a URL: <...>, [...], {...}, ${NAME}, $NAME, %NAME%. A password that merely starts with one of
// these characters is a password.
const TEMPLATE = /^(?:<.*>|\[.*\]|\{.*\}|\$\{.*\}|\$[A-Z_][A-Z0-9_]*|%[A-Za-z_]\w*%)$/;
const NOT_REAL_PASSWORD = /^[x*.-]+$|your|placeholder|change[-_]?me|replace[-_]?(?:me|with)|\.\.\.|example|dummy|fake|redacted/i;
// a throwaway password for a database container on your own machine
const LOCAL_PASSWORD = /^(?:postgres|password|passwd|secret|root|admin|mysql|redis|mongo|dev|local|user|test|example|devpass|devpassword|localpass|localpassword)\d{0,4}$/i;

const URL_PASSWORD = /^[a-z][a-z0-9+.-]{1,30}:\/\/[^/\s:@]*:([^/\s@]+)@(\[[^\]\s]+\]|[^:/?#\s]+)/i;
const QUERY_PASSWORD = /^[a-z][a-z0-9+.-]{1,30}:\/\/([^/?#\s@]+)[^?#\s]*\?(?:[^#\s]*&)?(?:password|passwd|pwd)=([^&#\s]+)/i;

const URL_KIND = { kind: 'url-password', provider: 'url', label: 'a URL with a password in it' };
function urlPassword(value) {
  const url = URL_PASSWORD.exec(value);
  const query = url ? null : QUERY_PASSWORD.exec(value);
  if (!url && !query) return null;
  const password = url ? url[1] : query[2];
  const host = (url ? url[2] : query[1]).replace(/:\d+$/, '');
  if (TEMPLATE.test(password) || isPlaceholderValue(password) || NOT_REAL_PASSWORD.test(password) || isLocalHost(host)) return null;
  // a host name with no dot is a container on your own machine (db, redis)
  if (!/[.:]/.test(host) && LOCAL_PASSWORD.test(password)) return null;
  return URL_KIND;
}

/** The whole value as one known key form, as a service-role token or as a private key. null for none, false for a stand-in. */
function keyForm(value) {
  for (const { kind, provider, label, re } of WHOLE_FORMS) {
    const m = re.exec(value);
    if (m) return isPlaceholderPart(m[1]) ? false : { kind, provider, label };
  }
  if (value.startsWith('eyJ')) {
    if (jwtClaims(value)?.role !== 'service_role' || isSupabaseDemoJwt(value) || supabasePublicKeyKind(value)) return null;
    return { kind: 'supabase-service-role', provider: 'supabase', label: 'a Supabase service-role token' };
  }
  return null;
}

/**
 * What private credential one value is or holds: { kind, provider, label }, or null when it is not recognizably one. A key inside a
 * longer value counts: after "Bearer ", inside a JSON string, in a list.
 */
export function classifyValue(text) {
  const value = String(text ?? '').trim();
  if (!value) return null;
  const whole = keyForm(value);
  if (whole !== null) return whole || null;
  if (value.includes('PRIVATE KEY')) {
    return privateKeys(value).some((h) => !h.placeholder) ? { kind: 'private-key', provider: 'private-key', label: 'a private key' } : null;
  }
  for (const word of value.split(/[\s"'\x60,;{}<>|]+/)) {
    const url = urlPassword(word);
    if (url) return url;
  }
  for (const word of value.split(/[\s"'\x60,;{}()\[\]<>|=:?&]+/)) {
    const form = keyForm(word);
    if (form) return form;
  }
  // a webhook address holds ":" and is looked at as written
  for (const word of value.split(/[\s"'\x60,;{}<>|]+/)) {
    const form = keyForm(word);
    if (form) return form;
  }
  return null;
}
