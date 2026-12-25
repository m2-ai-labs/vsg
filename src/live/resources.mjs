// What the builder hands to the cross-account test: two test accounts from the environment, and a list of account A's own addresses
// from vsg.live.json or --resources. Read before any request, so a mistake stops the run with nothing sent. A browser capture (HAR) is
// never tested as it is: it only becomes a list with every entry switched off (candidatesFromCapture).
// Also here: the one way any address is written down (createHider, writeUrl, writeText).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { UsageError } from '../core/errors.mjs';
import { classifyValue, findKeys } from '../checks/_lib/key-shapes.mjs';
import { cleanLine, scrubText, scrubUrl } from '../core/findings.mjs';
import { looksLikeItChangesSomething } from './refused.mjs';

export { looksLikeItChangesSomething };

export const MAX_RESOURCES = 100;
const MAX_FILE_BYTES = 50 * 1024 * 1024;
export const RESOURCE_FILE = 'vsg.live.json';

/** { accounts: { A: { cookie, authorization }, B }, secrets }. Only the environment is read. Error messages name the variable, never its value. */
export function readAccounts(env) {
  const accounts = {};
  const secrets = new Set();
  const read = (name, prefix) => {
    const value = String(env[name] ?? '').trim().replace(prefix, '');
    if (!value) return null;
    if (value.length > 16_384 || !/^[\x20-\x7e]+$/.test(value)) throw new UsageError(`${name} holds characters that cannot be sent in a request (a line break or a non-English character). Copy the value again as one line.`);
    secrets.add(value);
    return value;
  };
  for (const who of ['A', 'B']) {
    const cookie = read(`VSG_ACCOUNT_${who}_COOKIE`, /^cookie:\s*/i);
    const authorization = read(`VSG_ACCOUNT_${who}_AUTHORIZATION`, /^authorization:\s*/i);
    if (cookie) for (const pair of cookie.split(';')) { const v = pair.slice(pair.indexOf('=') + 1).trim(); if (v.length >= 4) secrets.add(v); }
    if (authorization) { const v = authorization.split(/\s+/).at(-1); if (v.length >= 4) secrets.add(v); }
    accounts[who] = { cookie, authorization };
  }
  return { accounts, secrets: [...secrets].sort((a, b) => b.length - a.length) };
}

// ---- hiding ----
// Every address VSG writes anywhere goes through createHider, writeUrl or writeText. A hidden part is written [hidden-k1a2b3c4]:
// a keyed hash of the part. The key is made once and kept in the VSG home, so a label stays the same between two runs on one machine
// (a retest can compare them) and cannot be turned back or confirmed by someone who only has the output files.
let hideKey = crypto.randomBytes(32); // used until a VSG home is named: stable within this process only

const KEY_TEXT = /^[0-9a-f]{64}$/;

/** Takes the hiding key from the VSG home, creating it once. */
export function useHideKey(home) {
  const file = path.join(home, 'hide.key');
  const read = () => { try { const t = fs.readFileSync(file, 'utf8').trim(); return KEY_TEXT.test(t) ? t : null; } catch { return null; } };
  let text = read();
  if (!text) {
    fs.mkdirSync(home, { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    try {
      fs.writeFileSync(tmp, `${crypto.randomBytes(32).toString('hex')}\n`, { mode: 0o600, flag: 'wx' });
      // a link never replaces an existing file, so two first runs at once end up with the same key
      try { fs.linkSync(tmp, file); } catch { if (!read()) fs.renameSync(tmp, file); }
    } finally { fs.rmSync(tmp, { force: true }); }
    text = read();
    if (!text) throw new UsageError(`${file} could not be read or written. Delete it and run again.`);
  }
  hideKey = Buffer.from(text, 'hex');
}

const mac = (...parts) => crypto.createHmac('sha256', hideKey).update(parts.join('\u0000')).digest('hex');
export const hiddenMark = (value) => `k${mac('hidden', value).slice(0, 8)}`;

// A live finding carries a keyed seal, so a later comparison can tell an entry VSG wrote on this machine from one typed into the file.
const sealOf = (check, title, url, ruleId) => mac('seal', check, ruleId ?? '', cleanLine(scrubText(title)), url ? cleanLine(scrubUrl(url)) : '').slice(0, 24);
export const sealFinding = (check, raw) => ({
  ...raw, sources: (raw.sources ?? [{ tool: raw.tool ?? check, ruleId: raw.ruleId ?? null }]).map((s) => ({ ...s, seal: sealOf(check, raw.title, raw.location?.url, s.ruleId) })),
});
export const sealHolds = (finding) => (finding.sources ?? []).some((s) => s?.seal && s.seal === sealOf(finding.check, finding.title, finding.location?.url, s.ruleId));

// A long run of token characters, a known key shape, or a piece of a test account's sign-in: nothing VSG should write down. Also
// shorter ids, emails, phone and national numbers, dates and names, which are just as private in a path.
const OPAQUE_RUN = /[A-Za-z0-9_-]{24,}/;
const ASSET_END = /\.(?:m?js|cjs|css|map|json|html?|png|jpe?g|gif|svg|webp|ico|pdf|csv|txt|xml|zip|woff2?)$/i;
const unpack = (text) => {
  let value = text;
  for (let i = 0; i < 3; i++) {
    let next = value;
    try { next = decodeURIComponent(value); } catch { break; }
    if (next === value) break;
    value = next;
  }
  return value;
};
function isOpaque(text, secrets) {
  const value = unpack(text);
  if (OPAQUE_RUN.test(value) || findKeys(value, { all: true }).length > 0 || classifyValue(value) !== null
    || secrets.some((s) => s.length >= 8 && value.includes(s))) return true;
  if (value.includes('@') || /(?:\d[ .()+-]{0,2}){7,}/.test(value)) return true; // an email, a phone or national number, a date
  if (/^[A-Z][a-z]+[-_ ][A-Z][a-z]+$/.test(value)) return true; // First-Last
  const stem = value.replace(ASSET_END, '');
  if (/(?=[a-fA-F]*\d)[0-9a-fA-F]{12,}/.test(stem)) return true;
  const packed = stem.replace(/[.~_+=\s-]/g, '');
  const digit = /\d/.test(packed);
  if (packed.length >= 16 && digit && /[A-Za-z]/.test(packed)) return true;
  if (packed.length >= 10 && digit && /[a-z]/.test(packed) && /[A-Z]/.test(packed)) return true;
  return /[+=]/.test(stem) && packed.length >= 12 && (digit || (/[a-z]/.test(packed) && /[A-Z]/.test(packed)));
}

// the part after one of these is usually a person
const PEOPLE = new Set(['u', 'user', 'users', 'people', 'person', 'patient', 'patients', 'customer', 'customers', 'member', 'members', 'profile', 'profiles',
  'client', 'clients', 'contact', 'contacts', 'employee', 'employees', 'student', 'students', 'author', 'authors']);
const NOT_A_PERSON = new Set(['me', 'self', 'current', 'new', 'all', 'list', 'search', 'count', 'profile', 'profiles', 'settings', 'preferences', 'export', 'invite', 'invites', 'stats', 'summary']);

/**
 * Turns an address into what VSG writes: opaque or personal path parts, matrix values and every query value become [hidden-k…].
 * "=" is written "~" and ":" is written %3A, so that the later text scrubbing cannot read any of it as "name: secret" and eat a mark.
 * { write(u) => { subject, label }, hidden() => [mark, …] }. The subject has no query string.
 */
export function createHider(secrets = []) {
  const marks = new Set();
  const hide = (raw) => {
    const mark = hiddenMark(raw);
    marks.add(mark);
    return `[hidden-${mark}]`;
  };
  // brackets the address itself holds are written as %5B %5D, so that [hidden-…] is only ever VSG's own mark
  const plain = (raw) => cleanLine(raw).replace(/\[/g, '%5B').replace(/\]/g, '%5D').replace(/:/g, '%3A').replace(/=/g, '%3D');
  const part = (raw) => (raw && isOpaque(raw, secrets) ? hide(raw) : plain(raw));
  const pair = (kv, always) => {
    const i = kv.indexOf('=');
    if (i < 0) return part(kv);
    const value = kv.slice(i + 1);
    return value ? `${part(kv.slice(0, i))}~${always ? hide(value) : part(value)}` : `${part(kv.slice(0, i))}~`;
  };
  const segment = (raw, before) => {
    if (raw.includes(';')) {
      const [head, ...rest] = raw.split(';');
      return [segment(head, before), ...rest.map((kv) => pair(kv, true))].join(';');
    }
    const person = raw && PEOPLE.has(before.toLowerCase()) && !/\d/.test(unpack(raw)) && !NOT_A_PERSON.has(unpack(raw).toLowerCase());
    return person ? hide(raw) : part(raw);
  };
  return {
    write(u) {
      const parts = u.pathname.split('/');
      const route = parts.map((p, i) => segment(p, i ? parts[i - 1] : '')).join('/');
      const query = u.search.slice(1).split('&').filter(Boolean).map((kv) => pair(kv, true)).join('&');
      return { subject: route, label: query ? `${route}?${query}` : route };
    },
    hidden: () => [...marks],
  };
}

/** A whole address as VSG writes it anywhere: origin, hidden path and query, no user name and no fragment. */
export function writeUrl(address, secrets = []) {
  let u;
  try { u = new URL(address); } catch { return '(an address that could not be read)'; }
  return `${u.origin}${createHider(secrets).write(u).label}`;
}

/** A name the site chose (a cookie name): hidden when it could be a token, an id, an email or other private data. */
export const writeName = (name) => (isOpaque(name, []) ? `[hidden-${hiddenMark(name)}]` : name);

/** An origin the site named (where a redirect leads), with a host label that could be a token or an id hidden. */
export const writeOrigin = (origin) => String(origin).replace(/^([a-z]+:\/\/)([^/:]+)/i, (_, scheme, host) => `${scheme}${/^[\d.]+$/.test(host) ? host : host.split('.').map((label) => (isOpaque(label, []) ? `[hidden-${hiddenMark(label)}]` : label)).join('.')}`);

/** A message that may quote addresses (an error, a reason), with each one written as writeUrl writes it. */
export const writeText = (text, secrets = []) => String(text ?? '').replace(/\bhttps?:\/\/[^\s"'<>)]+/gi, (u) => {
  const tail = /[.,;:]+$/.exec(u)?.[0] ?? '';
  return `${writeUrl(u.slice(0, u.length - tail.length), secrets)}${tail}`;
});

// A browser capture is full of code, styling, pictures and tracking, which are not account A's data.
const HAR_ASSET = /^\/_next\/(?:static|image)\/|\.(?:js|mjs|css|map|woff2?|ttf|otf|eot|ico|png|jpe?g|gif|webp|avif|svg|mp4|webm|mp3|wav|ogg)$/i;
const TRACKING = /(?:^|\/)(?:track|tracking|analytics|collect|telemetry|metrics|beacon|pixel|_vercel|__nextjs|sentry|ingest|gtag|rum)(?:\/|$)/i;

/**
 * The GET requests to this origin in a capture that answered with JSON or an HTML page. Nothing is sent. Returns
 * { resources: [{ url, enabled: false }], refused } for the builder to read and switch on. Every address is written with its private
 * parts hidden, so an entry that holds a mark needs the real value put back by hand before it can be switched on.
 */
export function candidatesFromCapture(data, origin) {
  if (!Array.isArray(data?.log?.entries)) throw new UsageError('That file is not a browser capture (HAR).');
  const resources = [];
  let refused = 0;
  const seen = new Set();
  const hider = createHider();
  for (const entry of data.log.entries) {
    const request = entry?.request;
    if (request?.method !== 'GET' || typeof request.url !== 'string') continue;
    let u;
    try { u = new URL(request.url); } catch { continue; }
    const url = `${u.pathname}${u.search}`;
    if (u.origin !== origin || u.username || u.password || seen.has(url)) continue;
    seen.add(url);
    const type = String(entry.response?.content?.mimeType ?? '').split(';')[0].trim().toLowerCase();
    if (HAR_ASSET.test(u.pathname) || TRACKING.test(u.pathname) || !(type === 'text/html' || /^application\/(?:[a-z.+-]*\+)?json$/.test(type))) continue;
    // the marks are written back as "name=value" so the list reads like addresses
    const written = hider.write(u).label.replace(/~/g, '=');
    if (looksLikeItChangesSomething(url)) { refused++; resources.push({ url: written, enabled: false, warning: 'This address looks like it changes something. Switch it on only if opening it only shows information, and then also add "confirmedReadOnly": true.' }); }
    else resources.push({ url: written, enabled: false });
  }
  return { resources, refused };
}

/**
 * Returns { items: [{ path, subject, label }], skipped: [{ label, why }], sessionCheck: { path, label } | null, hidden, notes, source }
 * or null when there is no list.
 * Throws UsageError for a file that cannot be used, including an address on another origin.
 */
export function loadResources({ repo, flag, cwd, origin, secrets = [] }) {
  const file = flag ? path.resolve(cwd, flag) : repo ? path.join(repo, RESOURCE_FILE) : null;
  if (!file) return null;
  const name = flag ? '--resources file' : RESOURCE_FILE;
  let data;
  try {
    // a project's own list is never followed through a link; a file the builder named may be one
    const stat = flag ? fs.statSync(file) : fs.lstatSync(file);
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) throw new UsageError(`The ${name} is not a file of a usable size.`);
    data = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
  } catch (e) {
    if (e instanceof UsageError) throw e;
    if (!flag && e.code === 'ENOENT') return null;
    // never the parser's message: it quotes the file, and a capture file holds cookies
    throw new UsageError(`The ${name} ${e.code ? `could not be read (${e.code})` : 'is not valid JSON'}.`);
  }
  const har = Array.isArray(data?.log?.entries);
  if (har) throw new UsageError(`The ${name} is a browser capture (HAR). VSG never replays a capture. Turn it into a list with "vsg verify ${origin} --from-capture <file>", switch on the addresses you want tested, then pass the list.`);
  if (!Array.isArray(data?.resources)) throw new UsageError(`The ${name} must be { "resources": [ { "url": "/api/..." } ] }.`);

  const items = [];
  const skipped = [];
  const notes = [];
  const seen = new Set();
  const hider = createHider(secrets);
  const off = [];
  const add = (u, confirmed, id) => {
    const pathAndQuery = `${u.pathname}${u.search}`;
    if (seen.has(pathAndQuery)) return;
    seen.add(pathAndQuery);
    const { subject, label } = hider.write(u);
    if (!confirmed && looksLikeItChangesSomething(pathAndQuery)) skipped.push({ label, why: `the address ${label} looks like it changes something (sign out, delete, confirm, send and the like), so it was not requested. If opening it only shows information, add "confirmedReadOnly": true to its entry in your list; if not, take it off the list` });
    else if (items.length >= MAX_RESOURCES) skipped.push({ label, why: `only ${MAX_RESOURCES} addresses are tested in one run` });
    // "id" and "confirmed" are for the cross-account test's sibling request; neither is written to any output
    else items.push({ path: pathAndQuery, subject, label, confirmed, id: typeof id === 'string' || typeof id === 'number' ? String(id) : null });
  };
  data.resources.forEach((r, i) => {
    if (r?.enabled === false) { off.push({ label: `entry ${i + 1}`, why: 'it is switched off ("enabled": false). Set "enabled": true on the addresses you want tested' }); return; }
    if (typeof r?.url === 'string' && /\[hidden-k[0-9a-f]{8}\]/.test(r.url)) { skipped.push({ label: `entry ${i + 1}`, why: `entry ${i + 1} still holds a [hidden-...] mark: put the real value back in its place` }); return; }
    add(onOrigin(r?.url, `Entry ${i + 1}`), r?.confirmedReadOnly === true, r?.id);
  });
  // switched-off entries were not chosen, so they do not make a run incomplete; with nothing chosen at all they explain why
  if (off.length && !items.length) skipped.push(...off);
  else if (off.length) notes.push(`${off.length} address(es) in the list are switched off and were not tested`);
  let sessionCheck = null;
  if (data.sessionCheck !== undefined) {
    const u = onOrigin(data.sessionCheck, 'sessionCheck');
    if (data.sessionCheckConfirmedReadOnly !== true && looksLikeItChangesSomething(`${u.pathname}${u.search}`)) throw new UsageError(`sessionCheck in the ${name} looks like an address that changes something. Use one that only shows information, such as /api/me. If this one only shows information, add "sessionCheckConfirmedReadOnly": true to the file.`);
    sessionCheck = { path: `${u.pathname}${u.search}`, label: hider.write(u).label };
  }
  return { items, skipped, sessionCheck, hidden: hider.hidden(), notes, source: name };

  function onOrigin(text, what) {
    let u = null;
    if (typeof text === 'string' && (text.startsWith('/') || /^https?:\/\//i.test(text))) { try { u = new URL(text, origin); } catch { u = null; } }
    if (!u || u.origin !== origin || u.username || u.password) throw new UsageError(`${what} of the ${name} is not a path on ${origin}. List paths such as /api/invoices/inv_123.`);
    return u;
  }
}
