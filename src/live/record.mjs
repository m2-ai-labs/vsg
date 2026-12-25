// "Does this answer hold account A's data?" (docs/live-contract.md, section 5). One answer is read into a small handle: its distinctive
// values, and a way to ask whether a value appears anywhere in it, whatever its format. The text stays inside the handle, so no code
// outside this file sees a body and nothing serializes it. Held in memory for the run and written nowhere.

// a counter or clock that changes on every request says nothing about whose record it is
const PER_REQUEST = /(request|trace|correlation)[-_]?id|nonce|csrf|timestamp|^ts$|^now$|server[-_]?time|generated[-_]?at|expires/i;
const MAX_VALUES = 500;
// fields that say whose record this is
const IDENTITY = /^(?:[Ii][Dd]|uuid|uid|[Ee]_?[Mm]ail|username|handle|owner|slug)$|(?:Id|_id|Email|_email)$/;
// the parts of a page that are the same on every page of a site
const CHROME = /<(head|style|nav|header|footer|aside)\b[^>]*>[\s\S]*?<\/\1\s*>/gi;
const SCRIPT = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

const unescapeText = (text) => text
  .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
  .replace(/\\([/"])/g, '$1')
  .replace(/&(#x[0-9a-fA-F]{1,6}|#\d{1,7}|[a-z]{2,4});/g, (all, e) => {
    if (e[0] !== '#') return ENTITIES[e] ?? all;
    const n = e[1] === 'x' ? parseInt(e.slice(2), 16) : Number(e.slice(1));
    return n <= 0x10ffff ? String.fromCodePoint(n) : all;
  });

const distinctive = (value) => {
  if (typeof value === 'number') return String(value).replace(/\D/g, '').length >= 4 ? String(value) : null;
  if (typeof value !== 'string') return null;
  const s = value.trim();
  return s.length >= 8 || (s.length >= 4 && /[\d@]/.test(s)) ? s : null;
};

// What can name a person or a record. Everything else (dates, amounts, states, codes) is shared by ordinary records, so it can
// support a leak but never make one.
const EMAIL = /[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+/;
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
const MONTH = '(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec|january|february|march|april|june|july|august|september|october|november|december)';
const DATE = [
  /^\d{4}-\d{1,2}(?:-\d{1,2})?(?:[T ]\d{1,2}:\d{2}.*)?$/, /^\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}(?:,? +\d{1,2}:\d{2}.*)?$/, /^\d{1,2}:\d{2}(?::\d{2})?(?:\s*[ap]\.?m\.?)?$/i,
  new RegExp(`^(?:[a-z]+,? +)?(?:\\d{1,2}(?:st|nd|rd|th)?[ -]+)?${MONTH}\\.?(?:[ ,-]+\\d{1,4}(?:st|nd|rd|th)?){0,2}(?:,? +(?:at )?\\d{1,2}:\\d{2}.*)?$`, 'i'),
];
const PHONE = /^(?=(?:\D*\d){8})(?:\+\d|\(\d|0\d)[\d ().\/-]{6,}\d$|^\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}$/;
const AMOUNT = /^[+\u2212-]?\s*(?:[A-Z]{3}|[\p{Sc}])?\s*[+-]?\d[\d.,' \u00a0\u202f]*\s*(?:%|[A-Z]{3}|[\p{Sc}])?$/u;
const VERSION = /^v?\d+(?:\.\d+)+(?:[-+][\w.]+)?$/i;
// a bank account number written in groups: an id, though it holds spaces
const IBAN = /^[A-Z]{2}\d{2}(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?$/;
const COLOUR = /^(?:#[0-9a-f]{3,8}|(?:rgb|hsl)a?\([^)]*\))$/i;
// words joined by - or _ whose only numbers are a year or a length of time: a tag or a plan name, not an id
const LABEL = /^(?:[A-Za-z]+|(?:19|20)[0-3]\d|\d{1,3}[dhmwy])(?:[-_](?:[A-Za-z]+|(?:19|20)[0-3]\d|\d{1,3}[dhmwy]))+$/;
const ADDRESS_LIKE = /^(?:[a-z][a-z0-9+.-]*:\/\/|\/|\.\.?\/)/i;
// words of headings and field labels: a heading made only of these names nobody
const LABEL_WORDS = new Set(('a account address all amount and at balance billing by created customer dashboard date description details due edit email for found from history home in info information invoice invoices item items list log member my name new next no not note notes number of on order orders out overview page paid payment plan previous price profile project quantity receipt reference report search settings sign status subscription summary tax team terms the to total type unit updated user view welcome your').split(' '));

/** True when a value can name account A or one of A's records: an email, a phone number, an id, a name, an address or a sentence. */
export const identifies = (value) => namingKind(value) !== null;

/** How a value names: 'name' (a person or company), 'other' (email, phone, id, street, sentence), or null when it names nobody. */
export function namingKind(value) {
  const s = String(value).trim();
  const as = (yes, kind = 'other') => (yes ? kind : null);
  if (ADDRESS_LIKE.test(s)) return as(!/\s/.test(s) && s.split(/[/?&=#]+/).slice(1).some((part) => part !== s && !ADDRESS_LIKE.test(part) && !/\.[a-z0-9]{2,5}$/i.test(part) && identifies(part)));
  if (EMAIL.test(s) || UUID.test(s)) return 'other';
  if (DATE.some((d) => d.test(s))) return null;
  if (PHONE.test(s) || IBAN.test(s)) return 'other';
  if (AMOUNT.test(s) || VERSION.test(s) || COLOUR.test(s)) return null;
  if (!/\s/.test(s)) return as(s.length >= 8 && /\p{L}/u.test(s) && /\d/.test(s) && !LABEL.test(s));
  const words = s.split(/\s+/).filter((w) => /\p{L}/u.test(w));
  if (words.length && words.every((w) => LABEL_WORDS.has(w.toLowerCase().replace(/[^\p{L}]/gu, '')))) return null;
  if (words.length >= 2 && words.filter((w) => /^[^\p{L}]*[\p{Lu}\p{Lo}]/u.test(w)).length >= 2 && !/\d/.test(s) && words.length <= 5) return 'name';
  if (/(?:^|\s)\d{1,5}[a-z]?(?:,|\s|$)/i.test(s) && words.some((w) => /^\p{Lu}\p{L}{4,}/u.test(w))) return 'other'; // a street and a number
  if (words.length >= 2 && words.filter((w) => /^[^\p{L}]*[\p{Lu}\p{Lo}]/u.test(w)).length >= 2 && words.length <= 5) return 'name';
  return as(s.length >= 24 && words.length >= 3);
}

/** What sort of thing a value is, in words that can be printed: the value itself is never shown. */
export function kindOf(value) {
  const s = String(value).trim();
  if (EMAIL.test(s)) return 'an email address';
  if (IBAN.test(s) || /^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s)) return 'a bank account number';
  if (PHONE.test(s)) return 'a phone number';
  if (UUID.test(s) || /^\S*\d\S*$/.test(s)) return 'an id or number';
  if (namingKind(s) === 'name') return 'a name';
  return 'a piece of text';
}

/** JSON as it is, behind an anti-hijacking prefix, or one value per line. undefined when it is none of these. */
function jsonOf(text) {
  const body = text.replace(/^\s*(?:\)\]\}'?,?|for\s*\(;;\);|while\s*\(1\);)/, '').trim();
  if (!/^[{[]/.test(body)) return undefined;
  try { return JSON.parse(body); } catch { /* not one document */ }
  const lines = body.split('\n').filter((l) => l.trim());
  if (lines.length < 2 || !lines.every((l) => /^\s*[{[]/.test(l))) return undefined;
  try { return lines.map((l) => JSON.parse(l)); } catch { return undefined; }
}

/** Every [field, value] of a parsed document. */
function* leaves(root) {
  const stack = [['', root]];
  while (stack.length) {
    const [field, value] = stack.pop();
    if (value && typeof value === 'object') {
      for (const [k, v] of Object.entries(value)) stack.push([Array.isArray(value) ? `${field}[]` : `${field}.${k}`, v]);
    } else yield [field, value];
  }
}
const nameOf = (field) => field.slice(field.lastIndexOf('.') + 1).replace(/\[\]$/, '');

/** The cells of one CSV (or tab or semicolon separated) line. */
const cells = (line) => [...line.matchAll(/"((?:[^"]|"")*)"|[^,;\t"]+/g)].map((m) => (m[1] === undefined ? m[0] : m[1].replace(/""/g, '"')));

// attributes that carry a page's data; framework, test and style attributes do not
const DATA_ATTR = /\s(data-[\w-]+|value|title|alt|aria-label)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
const NOT_DATA_ATTR = /^data-(?:testid|test|cy|slot|radix|reactid|state|sentry)/i;
function attributes(html) {
  const out = [];
  for (const [tag] of html.matchAll(/<[a-zA-Z][^>]*>/g)) {
    if (/\stype\s*=\s*["']?hidden\b/i.test(tag)) continue; // a hidden input holds tokens, not what the person sees
    for (const [, name, dq, sq] of tag.matchAll(DATA_ATTR)) {
      if (!NOT_DATA_ATTR.test(name) && !PER_REQUEST.test(name)) out.push(unescapeText(dq ?? sq ?? ''));
    }
  }
  return out;
}

/** The pieces of text of a web page or a plain text answer. */
function pieces(text) {
  if (/<(?:!doctype|html|body|div|main|section|p|h[1-6]|table|ul|span|form|pre)\b/i.test(text)) {
    const out = [];
    const rest = text.replace(/<!--[\s\S]*?-->/g, ' ').replace(SCRIPT, (_, attrs, inner) => {
      // data a page carries for its own scripts is still data; code is not
      const data = /\bjson\b/i.test(attrs) ? jsonOf(inner) : undefined;
      if (data !== undefined) for (const [field, v] of leaves(data)) if (!PER_REQUEST.test(nameOf(field))) out.push(v);
      return ' ';
    }).replace(CHROME, ' ');
    for (const part of rest.split(/<[^>]*>/)) out.push(unescapeText(part).replace(/\s+/g, ' '));
    out.push(...attributes(rest));
    return out;
  }
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  // a first line of plain words above more lines is the column names, which every export of that kind has
  if (lines.length > 1 && cells(lines[0]).length > 1 && cells(lines[0]).every((c) => /^[A-Za-z_ -]*$/.test(c))) lines.shift();
  return lines.flatMap(cells);
}

const MAX_DECODED = 64 * 1024;
/** The text behind any long base64 run, at most 64 KiB of it for one answer. */
function decodedRuns(text) {
  let out = '';
  for (const [run] of text.matchAll(/[A-Za-z0-9+/_-]{24,}={0,2}/g)) {
    if (out.length >= MAX_DECODED) break;
    const plain = Buffer.from(run.slice(0, Math.ceil((MAX_DECODED - out.length) / 3) * 4), 'base64').toString('utf8');
    const odd = plain.match(/[\u0000-\u0008\u000E-\u001F\uFFFD]/g)?.length ?? 0;
    if (odd * 10 < plain.length) out += `\n${plain}`;
  }
  return out.slice(0, MAX_DECODED);
}

// headers that say when, how and by what an answer was sent: their numbers would match a year or an amount by chance
const TRANSPORT = /^(?:date|expires|last-modified|age|etag|content-length|content-type|content-encoding|transfer-encoding|connection|keep-alive|cache-control|server|vary|via|accept-ranges|strict-transport-security|content-security-policy.*|permissions-policy|report-to|nel|alt-svc|server-timing|cf-.*|x-(?:request|trace|correlation|amzn|amz|vercel|cloud|runtime|response|ratelimit|powered).*|ratelimit.*|retry-after)$/i;
const percentDecoded = (text) => text.replace(/\+/g, ' ').replace(/(?:%[0-9a-fA-F]{2})+/g, (m) => { try { return decodeURIComponent(m); } catch { return m; } });

/** The response headers that can carry data (a Location, a cookie, a custom header), as text to search. */
export function headerText(headers) {
  const out = [];
  headers?.forEach?.((value, name) => {
    if (TRANSPORT.test(name)) return;
    out.push(value);
    if (value.includes('%') || value.includes('+')) out.push(percentDecoded(value));
  });
  return out.join('\n');
}

const WORD = /[\p{L}\p{N}_]/u;
/** True when `value` stands in `text` as a whole word or phrase, not as part of a longer one. */
function stands(text, value) {
  if (!value) return false;
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
    const before = text[at - 1] ?? '';
    const after = text[at + value.length] ?? '';
    if (!(WORD.test(value[0]) && WORD.test(before)) && !(WORD.test(value.at(-1)) && WORD.test(after))) return true;
  }
  return false;
}

/**
 * Reads one answer. Distinctive values: text of 8 or more characters, or 4 or more with a digit or "@"; numbers with 4 or more digits.
 * Values that are part of the requested address are left out: an error message may echo the id it was asked for.
 *
 * blank        true for an empty body and for null, [] and {}
 * values()     Map of value -> { identifying }: whether it can name A (see identifies)
 * has(value)   whether the value appears anywhere in the answer (body, headers or base64 inside them), whatever its letter case
 * holds(list)  the values of a list that appear in it
 * identity()   Map of field name -> Set of values, from every element of a list, for the fields that say whose record it is (JSON only)
 */
export function recordOf(buf, address = '', headers = '') {
  const trimmed = buf.toString('utf8').replace(/^\uFEFF/, '').trim();
  const blank = /^(?:|null|\[\s*\]|\{\s*\})$/.test(trimmed);
  let asked = address;
  try { asked = decodeURIComponent(address); } catch { /* keep as written */ }
  const ids = asked.split(/[/?&=]/).filter((p) => p.length >= 4 && /[\d@]/.test(p));
  const text = `${unescapeText(trimmed)}\n${headers}`;
  let searched = null;
  let parsed;
  let parsedDone = false;
  const json = () => { if (!parsedDone) { parsedDone = true; parsed = jsonOf(trimmed); } return parsed; };
  let found;

  function values() {
    if (found) return found;
    found = new Map();
    const add = (value, fromText) => {
      const s = distinctive(value);
      if (s === null || found.size >= MAX_VALUES || (s.length >= 3 && asked.includes(s))) return;
      if (fromText && ids.some((id) => s.includes(id))) return; // a heading such as "Invoice inv_1" only repeats the address
      const kind = namingKind(s);
      found.set(s, { identifying: kind !== null, name: kind === 'name' });
    };
    const root = json();
    if (root !== undefined) { for (const [field, v] of leaves(root)) if (!PER_REQUEST.test(nameOf(field))) add(v, false); }
    else for (const piece of pieces(trimmed)) add(piece, true);
    return found;
  }
  const searchable = () => searchText(text);
  const has = (value) => stands(searched ??= searchable(), value.toLowerCase());
  return {
    blank,
    values,
    has,
    holds: (list) => [...list].filter(has),
    records: () => records(trimmed, json()),
    ownIds: () => ownIds(json(), values()),
    identity() {
      const out = new Map();
      const root = json();
      if (root === undefined) return out;
      for (const [field, v] of leaves(root)) {
        const name = nameOf(field);
        if (IDENTITY.test(name) && (typeof v === 'string' ? v.trim() : typeof v === 'number')) out.set(name, (out.get(name) ?? new Set()).add(String(v).trim()));
      }
      return out;
    },
  };
}

/** Text as it is searched: also percent-decoded, with the text behind base64 runs, in lower case. */
const searchText = (text) => `${text}${text.includes('%') ? `\n${percentDecoded(text)}` : ''}${unescapeText(decodedRuns(text))}`.toLowerCase();

// ---- one record at a time (docs/live-contract.md, section 5, account B's own address) ----

const MAX_RECORDS = 5000;
// an id that says whose record it is; "planId" or "productId" can be the same for every customer
const OWNER_FIELD = /^(?:user|owner|account|customer|creator|author|member|client)[-_]?(?:id|uuid|e_?mail)$/i;
const OWN_ID = /^(?:id|_id|uuid|uid)$/i;
const PERSON_FIELD = /^(?:e_?mail|username|handle|owner)$|(?:Email|_email)$/i;
const usableId = (v) => (typeof v === 'number' || typeof v === 'string') && (String(v).trim().length >= 8 || (String(v).trim().length >= 4 && /[\d@]/.test(String(v))));

/** The ids and emails that name a record of a parsed document. A nested object's own "id" counts only when nothing around it has one. */
function idsIn(node, out = new Set(), inside = false) {
  if (!node || typeof node !== 'object') return out;
  const entries = Object.entries(node);
  const has = !Array.isArray(node) && entries.some(([k, v]) => OWN_ID.test(k) && usableId(v));
  for (const [k, v] of entries) {
    if (v && typeof v === 'object') idsIn(v, out, inside || has);
    else if (usableId(v) && !PER_REQUEST.test(k) && ((OWN_ID.test(k) && !inside) || OWNER_FIELD.test(k) || PERSON_FIELD.test(k))) out.add(String(v).trim());
  }
  return out;
}

const EMAILS = /[\p{L}\p{N}._%+-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+/gu;

// an address that stands on error and maintenance pages, footers and letterheads too: it names no one account
export const SERVICE_MAIL = /^(?:support|info|help|contact|admin|sales|hello|billing|team|status|office|service|no-?reply)@/i;

/**
 * The ids and emails a whole answer names as its own: those of its identity fields, and, when no field gives an email (a web page,
 * a CSV, a field named "to"), the email addresses among its values. Service addresses name no account.
 */
function ownIds(root, values) {
  const out = root === undefined ? new Set() : idsIn(root);
  if (![...out].some((v) => v.includes('@'))) for (const v of values.keys()) for (const [email] of v.matchAll(EMAILS)) out.add(email);
  return new Set([...out].filter((v) => !SERVICE_MAIL.test(v)));
}

const holdsObjects = (node) => Boolean(node && typeof node === 'object') && (Array.isArray(node) ? node.some((v) => v && typeof v === 'object') : Object.values(node).some(holdsObjects));

/** A document as its records: every element of a list, and what stands around the lists. */
function splitJson(node, out = []) {
  if (out.length >= MAX_RECORDS || !holdsObjects(node)) out.push(node);
  else if (Array.isArray(node)) for (const item of node) out.push(item);
  else {
    const rest = {};
    for (const [k, v] of Object.entries(node)) { if (holdsObjects(v)) splitJson(v, out); else rest[k] = v; }
    if (Object.keys(rest).length) out.push(rest);
  }
  return out;
}

const VOID = new Set('area base br col embed hr img input link meta source track wbr'.split(' '));
const ITEM = new Set(['tr', 'li', 'article']);
const BLOCK = new Set(['div', 'section', 'dl', 'tbody', 'table', 'ul', 'ol']);

/** A web page as its records: each row, list item or repeated block, and the rest of the page as one more. */
function splitHtml(html) {
  const root = { tag: '', children: [], start: 0, end: html.length };
  const stack = [root];
  for (const m of html.matchAll(/<(\/?)([a-zA-Z][\w:-]*)((?:[^<>"']|"[^"]*"|'[^']*')*)>/g)) {
    const tag = m[2].toLowerCase();
    if (m[1]) {
      const at = stack.findLastIndex((n) => n.tag === tag);
      if (at > 0) { for (const n of stack.splice(at)) n.end = m.index + m[0].length; }
      continue;
    }
    const node = { tag, cls: /\bclass\s*=\s*["']([^"']*)/i.exec(m[3])?.[1] ?? '', children: [], start: m.index, end: html.length };
    stack.at(-1).children.push(node);
    if (VOID.has(tag) || m[3].endsWith('/')) node.end = m.index + m[0].length;
    else if (stack.length < 200) stack.push(node);
  }
  const items = [];
  const walk = (node) => {
    const repeated = new Map();
    for (const c of node.children) if (BLOCK.has(c.tag) && c.children.length) repeated.set(`${c.tag} ${c.cls}`, (repeated.get(`${c.tag} ${c.cls}`) ?? 0) + 1);
    for (const c of node.children) {
      if (items.length < MAX_RECORDS && (ITEM.has(c.tag) || (BLOCK.has(c.tag) && c.children.length && repeated.get(`${c.tag} ${c.cls}`) > 1))) items.push(c);
      else walk(c);
    }
  };
  walk(root);
  let rest = '';
  let from = 0;
  for (const item of items) { rest += `${html.slice(from, item.start)} `; from = item.end; }
  return [...items.map((i) => html.slice(i.start, i.end)), rest + html.slice(from)];
}

const readable = (text) => unescapeText(text.replace(/<[^<>]*>/g, (tag) => ` ${[...tag.matchAll(DATA_ATTR)].map((a) => a[2] ?? a[3] ?? '').join(' ')} `)).replace(/[ \t]+/g, ' ');

function oneRecord(text, ids, whole = false) {
  let searched = null;
  return { has: (value) => stands(searched ??= searchText(text), value.toLowerCase()), named: ids.size > 0, ids, whole };
}

/**
 * The records an answer is made of, each with a way to ask what it holds: JSON list elements, HTML rows, items and repeated blocks,
 * lines of text. `named` is true when the record says whose it is (an id or an email). `whole` marks the answer of a page or a text
 * taken as one piece, which is only a record when it names no other email than the one asked about.
 */
function records(trimmed, root) {
  const jsonRecords = (value) => splitJson(value).map((node) => {
    const holder = { node };
    return oneRecord([...leaves(holder)].map(([, v]) => String(v)).join('\n'), idsIn(node));
  });
  if (root !== undefined) return jsonRecords(root);
  const emails = (text) => new Set(text.match(EMAILS) ?? []);
  if (/<(?:!doctype|html|body|div|main|section|p|h[1-6]|table|ul|span|form|pre)\b/i.test(trimmed)) {
    const out = [];
    const page = trimmed.replace(/<!--[\s\S]*?-->/g, ' ').replace(SCRIPT, (_, attrs, inner) => {
      const data = /\bjson\b/i.test(attrs) ? jsonOf(inner) : undefined;
      if (data !== undefined) out.push(...jsonRecords(data));
      return ' ';
    }).replace(CHROME, ' ');
    for (const piece of splitHtml(page)) { const text = readable(piece); out.push(oneRecord(text, emails(text))); }
    const all = readable(page);
    out.push(oneRecord(all, emails(all), true));
    return out;
  }
  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim()).slice(0, MAX_RECORDS);
  return [...lines.map((l) => oneRecord(l, emails(l))), oneRecord(trimmed, emails(trimmed), true)];
}

/**
 * True when the other answer is the other account's own record or list of the same kind: it names a different owner or id in a field
 * of the same name and none of A's. What the two records then share (a plan, a language, default settings) says nothing about A.
 */
export function anotherOwnersRecord(a, other) {
  const mine = a.identity();
  if (!mine.size || [...mine.values()].some((set) => [...set].some((v) => other.has(v)))) return false;
  const theirs = other.identity();
  return [...mine.keys()].some((name) => [...theirs.get(name) ?? []].some((v) => !/\*{3}|x{6}/i.test(v)));
}
