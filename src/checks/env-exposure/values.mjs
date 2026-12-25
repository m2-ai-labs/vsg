// Pure classifiers for env-exposure: what a variable NAME says, what a VALUE is, and what the two mean together.
// Behavior spec: docs/checks/env-exposure.md. Values are inspected here and never stored: callers keep only the returned description.
import { isLocalHost, isPlaceholderValue, isSupabaseDemoJwt, jwtClaims, supabasePublicKeyKind } from '../_lib/secrets.mjs';
import { classifyValue as keyIn, isPlaceholderPart } from '../_lib/key-shapes.mjs';

// ---- public prefixes ----
export const PUBLIC_PREFIXES = ['NEXT_PUBLIC', 'EXPO_PUBLIC', 'NUXT_PUBLIC', 'REACT_APP', 'GATSBY', 'VITE', 'PUBLIC', 'VUE_APP', 'NG_APP', 'STORYBOOK',
  'REDWOOD_ENV', 'RAZZLE', 'SNOWPACK_PUBLIC'];
const PREFIXES = PUBLIC_PREFIXES.join('|');
const PREFIX = new RegExp(`^(?:${PREFIXES})_`);
/** Every public-prefixed name in a piece of text (use with matchAll). */
export const PUBLIC_NAMES = new RegExp(`\\b((?:${PREFIXES})_[A-Za-z0-9_]*[A-Za-z0-9])\\b`, 'g');
/** True when a variable with this name is copied into what the browser or app receives. */
export const isPublicEnvName = (name) => PREFIX.test(name);
export const prefixOf = (name) => PREFIX.exec(name)?.[0] ?? '';
/** The words of a name, without its public prefix (so NEXT_PUBLIC_KEY is not read as a "PUBLIC_KEY"). */
// Config files use camelCase keys (openaiApiKey): they are split into words the same way.
export const wordsOf = (name) => name.replace(PREFIX, '').replace(/([a-z0-9])([A-Z])/g, '$1_$2').toUpperCase();

// ---- names ----
const DATABASE_ADDRESS = /(?:DATABASE|(?:^|_)DB|POSTGRES(?:QL)?(?:_PRISMA)?|MONGO(?:DB)?|(?:^|_)REDIS)_?(?:URL|URI)(?:_|$)/;
// a name about the address rather than the address itself
const ABOUT_END = /_(?:LABEL|NAME|CONFIGURED|PLACEHOLDER|HINT|ENABLED|LENGTH)$/;
const LIMIT_WORD = /(?:^|_)(?:MIN|MAX)(?:_|$)/;
// NEXT_PUBLIC_HAS_..._KEY and friends are usually on/off switches: not proof of a secret by the name alone
const SWITCH_START = /^(?:REQUIRES?|HAS|HAVE|IS|ENABLE|DISABLE|SHOW|HIDE|USE|ALLOW|SKIP|NEEDS?)_/;
const DESCRIPTIVE_END = /(?:^|_)(?:URL|URI|PATH|ROUTE|ROUTES|LENGTH|MIN|MAX|ENABLED|BETA|MODE|NAME|LABEL|SYMBOL|TTL|TIMEOUT|COUNT)$/;
const PUBLIC_ID_END = /(?:^|_)(?:CLIENT|APP|PROJECT|MEASUREMENT|TRACKING|ANALYTICS|SITE|PRICE|PRODUCT|PLAN|ACCOUNT|ORG|TENANT|POOL|BUCKET|MERCHANT|WIDGET|CONTAINER|PIXEL|SENDER|KEY)_ID$/;
const SECRET_ONLY = [
  /SERVICE_?ROLE/,
  /SECRET_?(?:ACCESS_?)?KEY/,
  /(?:^|_)SECRET$/,
  /PRIVATE_?KEY/,
  /(?:^|_)(?:PASSWORD|PASSWD)$/,
  // "PASS" alone is also a season pass or a day pass, so it needs a word that says it is a login
  /^PASS$|(?:^|_)(?:SMTP|DB|DATABASE|MAIL|EMAIL|ADMIN|USER|AUTH|APP|FTP|SSH|REDIS|POSTGRES|MYSQL|ROOT|SITE|IMAP|PROXY|API)_PASS$/,
  /_(?:PW|PWD)$/,
  /STRIPE_SK(?:_|$)/,
  /WEBHOOK_?SECRET/,
  /(?:OPENAI|ANTHROPIC)_?(?:API_?)?KEY/,
  // providers whose keys are all private: there is no publishable variant
  /(?:^|_)(?:GROQ|MISTRAL|COHERE|REPLICATE|DEEPSEEK|OPENROUTER|PERPLEXITY|ELEVENLABS|GEMINI|HUGGING_?FACE|RESEND|SENDGRID|MAILGUN|POSTMARK|TWILIO)_(?:API_|AUTH_)?(?:KEY|TOKEN)$/,
];
const SUSPICIOUS_WORD = /SECRET|SERVICE_?ROLE|PRIVATE|PASSWORD|PASSWD|TOKEN|KEY|AUTH|CREDENTIAL/;

/** True for a name that reads like an on/off switch (HAS_..., REQUIRE_..., SHOW_...). */
export const isSwitchName = (name) => SWITCH_START.test(wordsOf(name));

/** What a name alone says: 'secret' (only ever holds a secret), 'suspicious' (might) or 'plain'. */
export function nameClass(name) {
  const words = wordsOf(name);
  // Firebase's database address is part of the web configuration that is meant to be public.
  if (DATABASE_ADDRESS.test(words) && !/FIREBASE/.test(words) && !ABOUT_END.test(words)) return 'secret';
  if (words === 'DIRECT_URL') return 'suspicious'; // often a second database address
  if (DESCRIPTIVE_END.test(words) || PUBLIC_ID_END.test(words) || LIMIT_WORD.test(words)) return 'plain';
  if (SECRET_ONLY.some((re) => re.test(words))) return SWITCH_START.test(words) ? 'suspicious' : 'secret';
  return SUSPICIOUS_WORD.test(words) ? 'suspicious' : 'plain';
}

/** True when the name alone says it holds a secret. */
export const isSecretPublicName = (name) => nameClass(name) === 'secret';

// ---- values that are meant to be public ----
/** A legacy Supabase anon key. A token with a "sub" claim belongs to one signed-in user and is not this key. */
function isAnonJwt(v) {
  if (supabasePublicKeyKind(v) === 'anon key') return true;
  const claims = jwtClaims(v);
  return !!claims && claims.role === 'anon' && typeof claims.iss === 'string' && claims.sub === undefined;
}
const PUBLIC_RULES = [
  { kind: 'PostHog project key', name: /POSTHOG/, value: /^phc_[A-Za-z0-9]{16,}$/ },
  { kind: 'Sentry DSN', name: /SENTRY[A-Z0-9_]*DSN|DSN[A-Z0-9_]*SENTRY/, value: /^https:\/\/[0-9a-f]{16,64}(?::[^@/\s]*)?@[^/\s]+\/\d+$/i },
  { kind: 'Stripe publishable key', name: /STRIPE[A-Z0-9_]*(?:PUBLISHABLE|_PK)/, value: /^pk_(?:live|test)_[A-Za-z0-9]{8,}$/ },
  { kind: 'Supabase anon key', name: /SUPABASE[A-Z0-9_]*ANON/, value: isAnonJwt },
  { kind: 'Supabase publishable key', name: /SUPABASE[A-Z0-9_]*PUBLISHABLE/, value: (v) => supabasePublicKeyKind(v) === 'publishable key' },
  { kind: 'Google Maps browser key', name: /(?:GMAPS|MAPS)[A-Z0-9_]*(?:KEY|TOKEN)/, value: /^AIza[0-9A-Za-z_-]{30,}$/ },
  { kind: 'Mapbox public token', name: /MAPBOX/, value: /^pk\.[A-Za-z0-9._-]{20,}$/ },
  { kind: 'Firebase web configuration value', name: /FIREBASE[A-Z0-9_]*(?:API_?KEY|DATABASE_URL)/ },
  { kind: 'Algolia search key', name: /ALGOLIA[A-Z0-9_]*SEARCH[A-Z0-9_]*KEY/ },
  { kind: 'reCAPTCHA or Turnstile site key', name: /SITE_?KEY|(?:RECAPTCHA|TURNSTILE)[A-Z0-9_]*KEY/ },
  { kind: 'publishable or public key', name: /PUBLISHABLE|ANON_?KEY|PUBLIC_KEY/ },
];
const matchesValue = (rule, v) => (typeof rule.value === 'function' ? rule.value(v) : !!rule.value?.test(v));
const publicValueKind = (v) => PUBLIC_RULES.find((r) => matchesValue(r, v))?.kind ?? '';
const publicNameKind = (name) => PUBLIC_RULES.find((r) => r.name.test(wordsOf(name)))?.kind ?? '';

// ---- is it a real secret or a stand-in? ----
const STAND_IN = /test|dummy|fake|sample|example|placeholder|change[-_]?me|replace|your|redacted|insecure|\.\.\./i;
const COMMON_WORDS = /development|develop|dev|local|secret|password|passwd|pass|admin|root|postgres|mysql|redis|mongo|user|default|super|token|key|here|only|not|real|just|the|my|ci/gi;
/** False for short values, stand-ins and values made of everyday words and digits, such as "devpassword" or "test-secret". */
function strongEnough(v) {
  if (v.length < 8 || STAND_IN.test(v) || isPlaceholderValue(v) || isPlaceholderPart(v)) return false;
  return v.replace(COMMON_WORDS, '').replace(/[\d_.!@-]/g, '').length >= 4;
}

/** True when a value stored under a secret name looks like the secret itself (not a stand-in, a reference or an address). */
export function looksLikeRealSecret(value = '') {
  const v = String(value).trim();
  if (/^(?:encrypted:|ENC\[|op:|vault:|\$)/.test(v)) return false;
  const { type } = classifyValue(v);
  // an address with a login that is not "private" is one for this machine or a container next to it
  return type === 'private' || (type === 'opaque' && !URL_WITH_USERINFO.test(v) && strongEnough(v));
}

const TOKEN_NAME = /(?:^|_)(?:TOKEN|API_?KEY|ACCESS_?KEY|KEY_BASE|ENCRYPTION_KEY|APP_KEY|SIGNING_KEY|SESSION_KEY|COOKIE_KEY|PAT|CREDENTIALS?|SALT)$/;
/** True when a committed environment file must not hold a real value under this name. */
export function namesASecret(name, value = '') {
  if (publicByDesign(name, value)) return false;
  if (nameClass(name) === 'secret') return true;
  return !isPublicEnvName(name) && TOKEN_NAME.test(wordsOf(name));
}

/** For .env.example and similar files: true when the value has the shape of a real key, not a stand-in. */
export function realInExample(value = '') {
  const v = String(value).trim();
  if (!privateKind(v) || /example|placeholder|your|xxxx|changeme|dummy|fake|redacted/i.test(v)) return false;
  const url = URL_WITH_USERINFO.exec(v);
  if (!url || jwtClaims(v)) return true;
  const password = url[1].slice(url[1].indexOf(':') + 1);
  return !/^(?:host|hostname|db[-_]?host)$|[<[{]/i.test(url[2]) && strongEnough(password);
}

// ---- private values ----
// The captured group is the random part: a placeholder marker there means it is not a real key.
const PRIVATE_VALUES = [
  { kind: 'a Supabase secret key', re: /^sb_secret_([A-Za-z0-9_-]{8,})$/ },
  { kind: 'a Stripe live secret key', re: /^sk_live_([A-Za-z0-9*.]{8,})$/ },
  { kind: 'a Stripe test secret key', re: /^sk_test_([A-Za-z0-9*.]{8,})$/ },
  { kind: 'a Stripe restricted key', re: /^rk_(?:live|test)_([A-Za-z0-9*.]{8,})$/ },
  { kind: 'a Stripe webhook signing secret', re: /^whsec_([A-Za-z0-9+/=]{16,})$/ },
  { kind: 'an Anthropic key', re: /^sk-ant-([A-Za-z0-9_*.-]{12,})$/ },
  { kind: 'an OpenAI key', re: /^sk-([A-Za-z0-9_*.-]{12,})$/ },
  { kind: 'a GitHub token', re: /^(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)([A-Za-z0-9_*.]{10,})$/ },
  { kind: 'an AWS access key ID', re: /^AKIA([A-Z0-9*]{12,})$/ },
  { kind: 'a Slack token', re: /^xox[a-z]-([A-Za-z0-9*.-]{10,})$/ },
  { kind: 'a Resend key', re: /^re_([A-Za-z0-9]{8}_[A-Za-z0-9]{20,})$/ },
  { kind: 'a Groq key', re: /^gsk_([A-Za-z0-9]{32,})$/ },
  { kind: 'a Hugging Face token', re: /^hf_([A-Za-z0-9]{30,})$/ },
  { kind: 'a SendGrid key', re: /^SG\.([A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,})$/ },
  { kind: 'a Telegram bot token', re: /^\d{6,12}:AA([A-Za-z0-9_-]{30,})$/ },
  { kind: 'a Supabase account access token', re: /^sbp_([A-Za-z0-9]{32,})$/ },
  { kind: 'a Google OAuth client secret', re: /^GOCSPX-([A-Za-z0-9_-]{20,})$/ },
  { kind: 'an xAI key', re: /^xai-([A-Za-z0-9]{40,})$/ },
  { kind: 'a Replicate token', re: /^r8_([A-Za-z0-9]{30,})$/ },
  { kind: 'a Perplexity key', re: /^pplx-([A-Za-z0-9]{40,})$/ },
  { kind: 'a Discord webhook address (anyone holding it can post to your channel)', re: /^https:\/\/(?:(?:canary|ptb)\.)?discord(?:app)?\.com\/api\/webhooks\/\d{8,}\/([A-Za-z0-9_-]{30,})$/ },
  { kind: 'a Slack webhook address (anyone holding it can post to your channel)', re: /^https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/([A-Za-z0-9]{16,})$/ },
];
const PLACEHOLDER = /^[x*.-]+$|your|placeholder|change[-_]?me|replace[-_]?(?:me|with)|\.\.\./i;
// scheme://userinfo@host, split at the last "@" (one pass, so a long hostile value cannot stall the run)
const URL_WITH_USERINFO = /^[a-z][a-z0-9+.-]*:\/\/([^/?#\s]*)@(\[[^\]]+\]|[^:/?#\s]+)/i;

/** What private credential a value is ('' when it is not recognizably one). */
export function privateKind(value = '') {
  const v = String(value);
  if (jwtClaims(v)?.role === 'service_role') return isSupabaseDemoJwt(v) ? '' : 'a Supabase service-role token';
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(v)) return 'a private key block';
  for (const { kind, re } of PRIVATE_VALUES) {
    const m = re.exec(v);
    if (m) return PLACEHOLDER.test(m[1]) || /^(.)\1*$/.test(m[1]) ? '' : kind;
  }
  if (publicValueKind(v)) return ''; // an old Sentry DSN has the same shape as an address with a password
  // a known key inside a longer value: after "Bearer ", inside a JSON string
  if (/[\s"'{\[,;]/.test(v.trim())) {
    const inside = keyIn(v);
    if (inside && inside.kind !== 'url-password') return inside.label;
  }
  const url = URL_WITH_USERINFO.exec(v);
  const colon = url ? url[1].indexOf(':') : -1;
  if (colon < 0) return '';
  const password = url[1].slice(colon + 1);
  const host = url[2];
  if (!password) return '';
  // a local development database and a template such as [YOUR-PASSWORD] are not leaked credentials
  if (isLocalHost(host) || PLACEHOLDER.test(password) || isPlaceholderValue(password) || /^[<[{$]/.test(password)) return '';
  // a host name with no dot is a container on your own machine (db, redis); with a throwaway password that is local setup
  if (!/[.:]/.test(host) && !strongEnough(password)) return '';
  return 'an address with a user name and password in it';
}

/** Not a known private key, but shaped like a credential, so a public-looking name must not excuse it. */
function credentialShaped(v) {
  if (publicValueKind(v)) return false;
  if (/^(?:sk[_.-]|rk_|phx_|sb_secret_|whsec_)/.test(v)) return !PLACEHOLDER.test(v);
  return !!jwtClaims(v) && !isSupabaseDemoJwt(v);
}

const SECRET_IN_URL = /[?&](?:token|key|secret|sig|signature|auth|password|apikey|api_key|access_token)=|hooks\.slack\.com\/services\/|discord(?:app)?\.com\/api\/webhooks\//i;
const isPlainUrl = (v) => /^[a-z][a-z0-9+.-]*:\/\/[^\s@]*$/i.test(v) && !SECRET_IN_URL.test(v);

/**
 * Describes a value without keeping it: { type, kind, credential }. type is one of
 * 'none' (empty, placeholder or a reference to something else), 'private', 'public', 'flag', 'number', 'url', 'path' or 'opaque'.
 */
export function classifyValue(value = '') {
  const v = String(value).trim();
  const as = (type, kind = '') => ({ type, kind, credential: type !== 'none' && credentialShaped(v) });
  if (!v || /^\$[A-Za-z_({]|^<.*>$/.test(v)) return as('none');
  const secret = privateKind(v);
  if (secret) return { type: 'private', kind: secret, credential: true };
  const open = publicValueKind(v);
  if (open) return as('public', open);
  if (PLACEHOLDER.test(v)) return as('none');
  if (/^(?:true|false|yes|no|on|off|null|undefined)$/i.test(v)) return as('flag');
  if (/^-?\d{1,8}(?:\.\d+)?$/.test(v)) return as('number');
  if (isPlainUrl(v)) return as('url');
  if (/^\.{0,2}\/[a-z0-9_\-/]{0,60}$/i.test(v)) return as('path');
  return as('opaque');
}

const HARMLESS = new Set(['flag', 'number', 'url', 'path']);

/** The kind of public-by-design key a variable holds ('' when it is not one). */
export function publicByDesign(name, value = '') {
  if (privateKind(value)) return '';
  if (publicValueKind(value)) return publicValueKind(value);
  if (value && credentialShaped(value)) return '';
  return nameClass(name) === 'secret' ? '' : publicNameKind(name);
}

/**
 * Puts the names of one variable (more than one when a config file renames it) and its classified values together.
 * Returns { outcome: 'vulnerable' | 'unverified' | 'safe', by: 'value' | 'name', kind } where kind names a public-by-design family.
 */
export function judge(names, values) {
  if (values.some((v) => v.type === 'private')) return { outcome: 'vulnerable', by: 'value', kind: '' };
  const classes = names.map(nameClass);
  const given = values.filter((v) => v.type !== 'none');
  const is = (outcome, kind = '') => ({ outcome, by: 'name', kind });
  if (classes.includes('secret')) {
    const address = names.some((n) => /(?:URL|URI)$/i.test(n));
    if (given.length && given.every((v) => v.type === 'flag' || (address && v.type === 'url'))) return is('safe');
    // the value in the files is a public one, but the name asks for a secret: a person has to look
    if (given.length && given.every((v) => v.type === 'public')) return is('unverified');
    return is('vulnerable');
  }
  if (!classes.includes('suspicious')) return is('safe');
  if (values.some((v) => v.credential && v.type !== 'public')) return is('unverified');
  const kind = given.find((v) => v.type === 'public')?.kind || names.map(publicNameKind).find(Boolean) || '';
  if (kind) return is('safe', kind);
  return is(given.length && given.every((v) => HARMLESS.has(v.type)) ? 'safe' : 'unverified');
}
