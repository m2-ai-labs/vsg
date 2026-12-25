// The part of TOML a Workers configuration needs: tables, dotted tables and keys, strings, inline tables, arrays and plain values.
// Tolerant: a line it cannot read is skipped and counted, and nothing of its content is ever put into an error message.

const BARE_KEY = /[A-Za-z0-9_-]+/y;
const BARE_VALUE = /[^\s,\]}#]+/y;
const MAX_DEPTH = 20;

/**
 * { data, lines, errors }. `data` is a nested object, `lines` maps a key path (joined with \u0000) to its line number,
 * `errors` counts the places that could not be read.
 */
export function parseToml(text) {
  const src = String(text).replace(/^\uFEFF/, '');
  let at = 0;
  let line = 1;
  let errors = 0;
  const lines = new Map();
  const data = Object.create(null);

  const advance = (to) => {
    for (let i = src.indexOf('\n', at); i >= 0 && i < to; i = src.indexOf('\n', i + 1)) line++;
    at = to;
  };
  /** Skips spaces and comments, and line breaks too when `breaks` is set. */
  const space = (breaks = false) => {
    for (;;) {
      const c = src[at];
      if (c === ' ' || c === '\t' || c === '\r') at++;
      else if (c === '\n' && breaks) { at++; line++; }
      else if (c === '#') { const end = src.indexOf('\n', at); at = end < 0 ? src.length : end; }
      else return;
    }
  };
  const match = (re) => {
    re.lastIndex = at;
    const m = re.exec(src);
    if (m) at = re.lastIndex;
    return m?.[0] ?? null;
  };
  const fail = () => { throw new Error('unreadable'); };

  const ESCAPES = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\' };
  const string = () => {
    const quote = src[at];
    const triple = src.startsWith(quote.repeat(3), at);
    const close = triple ? quote.repeat(3) : quote;
    at += close.length;
    if (triple && src[at] === '\r') at++;
    if (triple && src[at] === '\n') { at++; line++; }
    let out = '';
    while (at < src.length) {
      if (src.startsWith(close, at)) { at += close.length; return out; }
      const c = src[at];
      if (c === '\n') { if (!triple) fail(); line++; }
      if (c === '\\' && quote === '"') {
        const next = src[at + 1];
        if (next === 'u' || next === 'U') {
          const size = next === 'u' ? 4 : 8;
          const code = Number.parseInt(src.slice(at + 2, at + 2 + size), 16);
          if (!(code >= 0 && code <= 0x10ffff)) fail();
          out += String.fromCodePoint(code);
          at += 2 + size;
        } else if (ESCAPES[next] !== undefined) { out += ESCAPES[next]; at += 2; }
        else { at++; while (/\s/.test(src[at] ?? '')) { if (src[at] === '\n') line++; at++; } } // line-ending backslash
        continue;
      }
      out += c;
      at++;
    }
    return fail();
  };

  const keyPath = () => {
    const parts = [];
    for (;;) {
      space();
      const part = src[at] === '"' || src[at] === "'" ? string() : match(BARE_KEY);
      if (part === null) fail();
      parts.push(part);
      space();
      if (src[at] !== '.') return parts;
      at++;
    }
  };

  const tableAt = (root, parts) => {
    let t = root;
    for (const p of parts) {
      if (Array.isArray(t[p])) t = t[p][t[p].length - 1];
      else {
        if (typeof t[p] !== 'object' || t[p] === null) t[p] = Object.create(null);
        t = t[p];
      }
    }
    return t;
  };

  const value = (path, depth) => {
    if (depth > MAX_DEPTH) fail();
    const c = src[at];
    if (c === '"' || c === "'") return string();
    if (c === '[') {
      at++;
      const items = [];
      for (;;) {
        space(true);
        if (src[at] === ']') { at++; return items; }
        items.push(value(path, depth + 1));
        space(true);
        if (src[at] === ',') at++;
        else if (src[at] !== ']') fail();
      }
    }
    if (c === '{') {
      at++;
      const table = Object.create(null);
      for (;;) {
        space(true);
        if (src[at] === '}') { at++; return table; }
        pair(table, path, depth + 1);
        space(true);
        if (src[at] === ',') at++;
        else if (src[at] !== '}') fail();
      }
    }
    const bare = match(BARE_VALUE);
    if (bare === null) fail();
    if (bare === 'true' || bare === 'false') return bare === 'true';
    const n = Number(bare.replace(/_/g, ''));
    return Number.isFinite(n) ? n : { date: true };
  };

  function pair(table, prefix, depth) {
    const startLine = line;
    const parts = keyPath();
    if (src[at] !== '=') fail();
    at++;
    space();
    const full = [...prefix, ...parts];
    lines.set(full.join('\u0000'), startLine);
    const v = value(full, depth);
    tableAt(table, parts.slice(0, -1))[parts.at(-1)] = v;
  }

  let current = data;
  let prefix = [];
  while (at < src.length) {
    space(true);
    if (at >= src.length) break;
    try {
      if (src[at] === '[') {
        const array = src[at + 1] === '[';
        at += array ? 2 : 1;
        prefix = keyPath();
        if (!src.startsWith(array ? ']]' : ']', at)) fail();
        at += array ? 2 : 1;
        if (array) {
          const parent = tableAt(data, prefix.slice(0, -1));
          const name = prefix.at(-1);
          if (!Array.isArray(parent[name])) parent[name] = [];
          current = Object.create(null);
          parent[name].push(current);
        } else current = tableAt(data, prefix);
      } else pair(current, prefix, 0);
      space();
      if (at < src.length && src[at] !== '\n') fail();
    } catch {
      errors++;
      // after a broken header the following keys belong to nothing we know
      if (src[at] === '[' || prefix === null) { current = Object.create(null); prefix = []; }
      const end = src.indexOf('\n', at);
      advance(end < 0 ? src.length : end);
    }
  }
  return { data, lines, errors };
}
