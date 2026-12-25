// Hidden characters that hide something from a reader: tag characters, direction controls that reorder text, and runs of
// invisible characters that can encode content. Emoji sequences, the joiners that Persian, Arabic, Indic and other scripts
// need, kanji variants and direction marks around right-to-left text are ordinary writing and are never flagged.

const CANDIDATE = /[\u00AD\u034F\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200D\u2060-\u2064\u206A-\u206F\u3164\uFEFF\uFFA0\u202A-\u202E\u2066-\u2069\uFE00-\uFE0F\u{E0000}-\u{E01EF}]/gu;
// The three flags that are drawn: England, Scotland, Wales. Other tag words after a black flag show as a plain flag and hide the word.
const FLAG = /\u{1F3F4}\u{E0067}\u{E0062}(?:\u{E0065}\u{E006E}\u{E0067}|\u{E0073}\u{E0063}\u{E0074}|\u{E0077}\u{E006C}\u{E0073})\u{E007F}/gu;
// Scripts whose spelling uses the zero-width joiner or non-joiner.
const JOINING = /[\u0600-\u06FF\u0700-\u074F\u0750-\u077F\u07C0-\u07FF\u0840-\u08FF\u0900-\u0DFF\u1000-\u109F\u1780-\u17FF\u1800-\u18AF\uA8E0-\uA8FF\uFB50-\uFDFF\uFE70-\uFEFC]/u;
const RTL = /[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFC]/u;
const HAN = /\p{Script=Han}/u;

const PICTO = /^\p{Extended_Pictographic}$/u;
const MODIFIER = /^\p{Emoji_Modifier}$/u;
const EMOJI = /^\p{Emoji}$/u;
const hex = (cp) => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
const isSelector = (cp) => (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
// A stray one of these is worth a note. A stray one of the others (a soft hyphen, a filler) is ordinary typography.
const NOTABLE = (cp) => (cp >= 0x200b && cp <= 0x200d) || cp === 0x2060 || cp === 0xfeff || isSelector(cp);
const RUN = 4;
const MANY = 16;

function prevCp(text, i) {
  if (i < 1) return null;
  const lo = text.charCodeAt(i - 1);
  if (lo >= 0xdc00 && lo <= 0xdfff && i >= 2) {
    const hi = text.charCodeAt(i - 2);
    if (hi >= 0xd800 && hi <= 0xdbff) return { cp: ((hi - 0xd800) << 10) + (lo - 0xdc00) + 0x10000, at: i - 2 };
  }
  return { cp: lo, at: i - 1 };
}
const charAt = (text, i) => (i >= 0 && i < text.length ? String.fromCodePoint(text.codePointAt(i)) : '');

/** True when the character at i is part of ordinary writing. */
function ordinary(text, i, cp) {
  const prev = prevCp(text, i);
  const before = prev ? String.fromCodePoint(prev.cp) : '';
  const after = charAt(text, i + String.fromCodePoint(cp).length);
  const hidden = (c) => c !== '' && c.search(CANDIDATE) >= 0;
  if (cp === 0xfeff) return i === 0;
  if (cp === 0x200c || cp === 0x200d) {
    if (hidden(after) || (hidden(before) && !isSelector(prev.cp))) return false;
    if (JOINING.test(before) || JOINING.test(after)) return true;
    if (cp === 0x200d) {
      let p = prev;
      while (p && (p.cp === 0xfe0f || MODIFIER.test(String.fromCodePoint(p.cp)))) p = prevCp(text, p.at);
      return !!p && PICTO.test(String.fromCodePoint(p.cp)) && after !== '' && PICTO.test(after);
    }
    return false;
  }
  if (isSelector(cp)) {
    if (!prev || (after !== '' && isSelector(after.codePointAt(0)))) return false;
    if (cp >= 0xe0100) return HAN.test(before);
    let p = prev;
    while (p && MODIFIER.test(String.fromCodePoint(p.cp))) p = prevCp(text, p.at);
    if (!p || isSelector(p.cp)) return false;
    const c = String.fromCodePoint(p.cp);
    const keycap = /^[0-9#*]$/.test(c) && charAt(text, i + 1) === '\u20e3';
    return PICTO.test(c) || (EMOJI.test(c) && !/^[0-9#*]$/.test(c)) || keycap;
  }
  return false;
}

function lineIndex(text) {
  const starts = [0];
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  const at = (idx) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= idx) lo = mid; else hi = mid - 1; }
    return { line: lo + 1, col: idx - starts[lo] + 1 };
  };
  const lineText = (line) => text.slice(starts[line - 1], starts[line] ?? text.length);
  return { at, lineText };
}

/**
 * tier: "strict" (an assistant obeys the file or it runs by itself), "code", "lockfile" or "ordinary".
 * Returns one issue per rule: { rule, severity, line, count, evidence, signature }.
 */
export function scanUnicode(text, tier) {
  if (text.search(CANDIDATE) < 0) return [];
  const flags = [...text.matchAll(FLAG)].map((m) => [m.index, m.index + m[0].length]);
  const inFlag = (i) => flags.some(([a, b]) => i >= a && i < b);
  const where = lineIndex(text);
  const rtlLines = new Map();
  const rtl = (line) => { if (!rtlLines.has(line)) rtlLines.set(line, RTL.test(where.lineText(line))); return rtlLines.get(line); };
  const tag = [];
  const bidi = [];
  const strays = [];
  for (const m of text.matchAll(CANDIDATE)) {
    const i = m.index;
    const cp = m[0].codePointAt(0);
    const item = { cp, i, end: i + m[0].length, ...where.at(i) };
    if (cp >= 0xe0000 && cp <= 0xe007f) { if (!inFlag(i)) tag.push(item); continue; }
    if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
      // overrides always reorder; embeddings and isolates are how a Latin name is placed inside right-to-left text
      if (cp === 0x202d || cp === 0x202e || !rtl(item.line)) bidi.push(item);
      continue;
    }
    if (!ordinary(text, i, cp)) strays.push(item);
  }
  // neighbours make a run; a run is what can carry a message
  const runs = [];
  for (const s of strays) {
    const last = runs.at(-1);
    if (last && last.at(-1).end === s.i) last.push(s); else runs.push([s]);
  }
  const selectors = (run) => run.every((x) => isSelector(x.cp));
  const long = runs.filter((r) => r.length >= RUN || (r.length >= 2 && selectors(r)));
  const short = runs.filter((r) => !long.includes(r)).flat().filter((x) => NOTABLE(x.cp));
  const spread = short.length >= MANY;

  const loud = tier === 'strict' || tier === 'code';
  const out = [];
  const list = (items) => items.slice(0, 8).map((x) => `${hex(x.cp)} at ${x.line}:${x.col}`).join(', ') + (items.length > 8 ? `, and ${items.length - 8} more` : '');
  const issue = (rule, severity, items, extra = {}) => out.push({ rule, severity, line: items[0].line, count: items.length, evidence: list(items), signature: items.map((x) => hex(x.cp)).join(''), ...extra });
  if (tag.length) {
    const decoded = tag.map((x) => (x.cp >= 0xe0020 && x.cp <= 0xe007e ? String.fromCharCode(x.cp - 0xe0000) : '')).join('');
    issue('tag-characters', tier === 'ordinary' ? 'medium' : 'critical', tag, { evidence: `${list(tag)}${decoded ? `; decoded hidden text: "${decoded.slice(0, 200)}"` : ''}` });
  }
  if (bidi.length) issue('bidi-controls', tier === 'strict' || tier === 'lockfile' ? 'critical' : tier === 'code' ? 'high' : 'medium', bidi);
  if (tier === 'lockfile') return out;
  for (const [rule, pick] of [['zero-width', (r) => !selectors(r)], ['variation-selectors', selectors]]) {
    const encoded = long.filter(pick).flat();
    const others = short.filter((x) => isSelector(x.cp) === (rule === 'variation-selectors'));
    if (encoded.length || (spread && others.length)) issue(rule, loud ? 'high' : 'medium', [...encoded, ...others].sort((a, b) => a.i - b.i));
    else if (loud && others.length) issue(rule, 'medium', others);
  }
  return out;
}
