// Linear SQL tokenizer and small token helpers for supabase-static. Comments are dropped here, so nothing later can be fooled by
// the text of a comment. Quoted identifiers, string literals and dollar-quoted bodies are single tokens.
// Token kinds: w = unquoted word (lowercased), q = "quoted identifier", s = 'string', d = $tag$ body $tag$, n = number, p = punctuation.
const WORD = /[A-Za-z_\u0080-\uffff][\w$\u0080-\uffff]*/y;
const DOLLAR = /\$([A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*)?\$/y;
const NUMBER = /\d[\d.]*(?:[eE][+-]?\d+)?/y;
const PARAM = /\$\d+/y;

/** Control characters in a name would reach the terminal and the report, so they are replaced. */
export const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, '?');

/**
 * Returns the token array. `toks.unterminated` is set ('comment', 'string', 'quoted name' or 'dollar-quoted body') when the text
 * ends inside one of those, because everything after its start was then not read as SQL.
 */
export function tokenize(sql) {
  const toks = [];
  const n = sql.length;
  let i = 0;
  let line = 1;
  let first = 0; // index in toks of the current statement's first token
  let lineStart = true; // only spaces since the last newline
  const countLines = (from, to) => { for (let k = from; k < to; k++) if (sql[k] === '\n') line++; };
  const quoted = (q, escapes, what) => {
    let out = '';
    i++; // opening quote
    while (i < n) {
      const c = sql[i];
      if (c === '\n') line++;
      if (escapes && c === '\\' && i + 1 < n) { out += sql[i + 1]; if (sql[i + 1] === '\n') line++; i += 2; continue; }
      if (c === q) { if (sql[i + 1] === q) { out += q; i += 2; continue; } i++; return out; }
      out += c; i++;
    }
    toks.unterminated = what;
    return out;
  };
  while (i < n) {
    const c = sql[i];
    if (c === '\n') { line++; i++; lineStart = true; continue; }
    if (c === ' ' || c === '\t' || c === '\r' || c === '\f' || c === '\v') { i++; continue; }
    if (c === '-' && sql[i + 1] === '-') { while (i < n && sql[i] !== '\n') i++; continue; }
    // a psql command such as \connect or \restrict (database dumps) is not SQL
    if (c === '\\' && lineStart) { while (i < n && sql[i] !== '\n') i++; continue; }
    lineStart = false;
    if (c === '/' && sql[i + 1] === '*') {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (sql[i] === '/' && sql[i + 1] === '*') { depth++; i += 2; } else if (sql[i] === '*' && sql[i + 1] === '/') { depth--; i += 2; } else { if (sql[i] === '\n') line++; i++; }
      }
      if (depth > 0) toks.unterminated = 'comment';
      continue;
    }
    const start = i;
    const l = line;
    const push = (k, v) => toks.push({ k, v, line: l, pos: start, end: i });
    if (c === "'") { push('s', quoted("'", false, 'string')); continue; }
    if ((c === 'e' || c === 'E') && sql[i + 1] === "'") { i++; push('s', quoted("'", true, 'string')); continue; }
    if (c === '"') { push('q', clean(quoted('"', false, 'quoted name'))); continue; }
    if (c === '$') {
      DOLLAR.lastIndex = i;
      const m = DOLLAR.exec(sql);
      if (m) {
        const tag = m[0];
        const bodyStart = i + tag.length;
        const close = sql.indexOf(tag, bodyStart);
        const body = close === -1 ? sql.slice(bodyStart) : sql.slice(bodyStart, close);
        if (close === -1) toks.unterminated = 'dollar-quoted body';
        countLines(bodyStart, bodyStart + body.length);
        i = close === -1 ? n : close + tag.length;
        push('d', body);
        continue;
      }
      PARAM.lastIndex = i;
      const pm = PARAM.exec(sql);
      i += pm ? pm[0].length : 1;
      push('n', sql.slice(start, i));
      continue;
    }
    WORD.lastIndex = i;
    const w = WORD.exec(sql);
    if (w) { i += w[0].length; push('w', w[0].toLowerCase()); continue; }
    NUMBER.lastIndex = i;
    const num = NUMBER.exec(sql);
    if (num) { i += num[0].length; push('n', num[0]); continue; }
    i++;
    push('p', c);
    if (c === ';') {
      // the data lines of "copy ... from stdin" in a dump end with a line holding only \.
      if (W(toks[first], 'copy') && toks.slice(first).some((t) => W(t, 'stdin'))) {
        const end = sql.indexOf('\n\\.', i);
        const to = end === -1 ? n : end + 3;
        countLines(i, to);
        i = to;
      }
      first = toks.length;
    }
  }
  return toks;
}

/** Splits tokens at top-level semicolons. Each statement: { toks, line, start, end }. */
export function splitStatements(toks) {
  const out = [];
  let cur = [];
  const flush = () => { if (cur.length) out.push({ toks: cur, line: cur[0].line, start: cur[0].pos, end: cur[cur.length - 1].end }); cur = []; };
  for (const t of toks) { if (t.k === 'p' && t.v === ';') flush(); else cur.push(t); }
  flush();
  return out;
}

/** Database dumps quote every name. A quoted name that needs no quotes means the same without them. */
export const bare = (toks) => toks.map((t) => (t.k === 'q' && /^[a-z_][a-z0-9_$]*$/.test(t.v) ? { ...t, k: 'w' } : t));

export const W = (t, v) => t?.k === 'w' && t.v === v;
export const P = (t, v) => t?.k === 'p' && t.v === v;
export const isName = (t) => t?.k === 'w' || t?.k === 'q';
export const isString = (t) => t?.k === 's' || t?.k === 'd';
export const seq = (toks, i, ...ws) => ws.every((w, j) => W(toks[i + j], w));

/** Qualified name at i: { schema, name, next }. Unqualified names are in schema public. Unquoted names are lowercased. */
export function qname(toks, i) {
  const parts = [];
  let j = i;
  while (isName(toks[j])) {
    parts.push(toks[j].v);
    j++;
    if (P(toks[j], '.') && isName(toks[j + 1])) { j++; continue; }
    break;
  }
  if (!parts.length) return null;
  return { schema: parts.length > 1 ? parts[parts.length - 2] : 'public', name: parts[parts.length - 1], next: j };
}

/** For every "(" the index of its ")", found in one pass. */
export function parenPairs(toks) {
  const open = [];
  const pairs = new Map();
  for (let i = 0; i < toks.length; i++) {
    if (P(toks[i], '(')) open.push(i);
    else if (P(toks[i], ')') && open.length) pairs.set(open.pop(), i);
  }
  return pairs;
}

/** Index of the ")" matching the "(" at i, or -1. */
export function closing(toks, i) {
  let depth = 0;
  for (let j = i; j < toks.length; j++) {
    if (P(toks[j], '(')) depth++;
    else if (P(toks[j], ')') && --depth === 0) return j;
  }
  return -1;
}

/** toks[i] must be "(": returns { inner, next } where next is the index after the matching ")". */
export function group(toks, i) {
  if (!P(toks[i], '(')) throw new Error('expected "("');
  const j = closing(toks, i);
  if (j === -1) throw new Error('unbalanced parentheses');
  return { inner: toks.slice(i + 1, j), next: j + 1 };
}

/** Splits tokens at commas that are outside every () and []. */
export function splitCommas(toks) {
  const parts = [[]];
  let depth = 0;
  for (const t of toks) {
    if (P(t, '(') || P(t, '[')) depth++;
    else if (P(t, ')') || P(t, ']')) depth--;
    if (depth === 0 && P(t, ',')) parts.push([]); else parts[parts.length - 1].push(t);
  }
  return parts.filter((p) => p.length);
}

/** Tokens back to one normalized line of SQL. */
export function render(toks) {
  let out = '';
  let prev = null;
  for (const t of toks) {
    const text = t.k === 's' ? `'${clean(t.v).replace(/'/g, "''")}'` : t.k === 'd' ? "'...'" : t.k === 'q' ? `"${t.v.replace(/"/g, '""')}"` : t.v;
    const tight = !prev || (prev.k === 'p' && (prev.v === '(' || prev.v === '.' || prev.v === '[')) || (t.k === 'p' && [')', ',', '.', '(', '[', ']'].includes(t.v))
      || (t.k === 'p' && prev.k === 'p' && prev.end === t.pos);
    out += tight ? text : ` ${text}`;
    prev = t;
  }
  return out;
}
