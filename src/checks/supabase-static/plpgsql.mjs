// Reads the body of a DO block or function without running it: the statements it holds, whether each one always runs, and the SQL it
// passes to EXECUTE. It also reads loops that run the same SQL for a list of tables or for every table of a schema. One linear pass.
import { P, W, clean, isName, isString, qname, render, seq, splitCommas, splitStatements, tokenize, closing } from './tokenizer.mjs';

export const PARAM = '__vsg_param__';
const SQL_VERBS = new Set(['create', 'alter', 'drop', 'grant', 'revoke', 'insert', 'update', 'delete']);

/** format() placeholders (%I, %s, %L, %1$I) become PARAM, or the argument's text when that argument is a plain string. */
export function fillFormat(format, args) {
  let next = 0;
  return format.replace(/%%|%(?:(\d+)\$)?-?\d*([IsL])/g, (m, pos, kind) => {
    if (m === '%%') return '%';
    const arg = args[pos ? Number(pos) - 1 : next++];
    if (kind !== 'L' && arg?.length === 1 && arg[0].k === 's' && /^[A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)?$/.test(arg[0].v)) return arg[0].v;
    return ` ${PARAM} `;
  });
}

const quoteIdent = (v) => `"${String(v).replace(/"/g, '""')}"`;
const quoteLiteral = (v) => `'${String(v).replace(/'/g, "''")}'`;

/**
 * The text an expression builds from string literals, ||, format(), concat(), quote_ident(), quote_literal() and the names in env
 * (loop variables and parameters whose value is known). null when anything else is involved.
 */
export function evalText(toks, env = new Map(), depth = 0) {
  if (!toks?.length || depth > 10 || toks.length > 2000) return null;
  const parts = [[]];
  let level = 0;
  for (let i = 0; i < toks.length; i++) {
    if (P(toks[i], '(')) level++;
    else if (P(toks[i], ')')) level--;
    if (level === 0 && P(toks[i], '|') && P(toks[i + 1], '|')) { parts.push([]); i++; } else parts[parts.length - 1].push(toks[i]);
  }
  let out = '';
  for (const part of parts) {
    const value = termText(part, env, depth);
    if (value === null) return null;
    out += value;
    if (out.length > 20_000) return null;
  }
  return out;
}

function termText(toks, env, depth) {
  let t = toks;
  // a trailing cast such as ::text does not change the text
  for (let i = 0; i + 1 < t.length; i++) if (P(t[i], ':') && P(t[i + 1], ':') && t.slice(i + 2).every((x) => x.k === 'w')) { t = t.slice(0, i); break; }
  if (!t.length) return null;
  if (t.length === 1 && (isString(t[0]) || t[0].k === 'n')) return t[0].v;
  if (isName(t[0]) && t.length === 1) return env.get(t[0].v) ?? null;
  if (isName(t[0]) && P(t[1], '.') && isName(t[2]) && t.length === 3) return env.get(`${t[0].v}.${t[2].v}`) ?? null;
  if (P(t[0], '(') && closing(t, 0) === t.length - 1) return evalText(t.slice(1, -1), env, depth + 1);
  if (t[0].k !== 'w' || !P(t[1], '(') || closing(t, 1) !== t.length - 1) return null;
  const args = splitCommas(t.slice(2, -1));
  const values = args.map((a) => evalText(a, env, depth + 1));
  if (t[0].v === 'concat') return values.includes(null) ? null : values.join('');
  if (t[0].v === 'quote_ident') return values[0] == null ? null : quoteIdent(values[0]);
  if (t[0].v === 'quote_literal' || t[0].v === 'quote_nullable') return values[0] == null ? null : quoteLiteral(values[0]);
  if (t[0].v !== 'format' || values[0] == null) return null;
  let next = 1;
  let unknown = false;
  const out = values[0].replace(/%%|%(?:(\d+)\$)?-?\d*([IsL])/g, (m, pos, kind) => {
    if (m === '%%') return '%';
    const value = values[pos ? Number(pos) : next++];
    if (value == null) { unknown = true; return m; }
    return kind === 'I' ? quoteIdent(value) : kind === 'L' ? quoteLiteral(value) : value;
  });
  return unknown ? null : out;
}

/**
 * The argument of EXECUTE (tokens after the word). Returns { expr } plus { sql, format, args } when the text is readable, or
 * { pieces } (the string literals inside the expression) when it is built in a way VSG cannot follow.
 */
export function executeText(toks) {
  let end = toks.length;
  let depth = 0;
  for (let i = 0; i < toks.length; i++) {
    if (P(toks[i], '(')) depth++;
    else if (P(toks[i], ')')) depth--;
    else if (depth === 0 && (W(toks[i], 'using') || W(toks[i], 'into'))) { end = i; break; }
  }
  const expr = toks.slice(0, end);
  const sql = evalText(expr);
  if (sql !== null) return { expr, sql, args: [] };
  if (W(expr[0], 'format') && P(expr[1], '(') && closing(expr, 1) === expr.length - 1) {
    const [format, ...args] = splitCommas(expr.slice(2, -1));
    if (format?.length === 1 && isString(format[0])) return { expr, sql: fillFormat(format[0].v, args), format: format[0].v, args };
  }
  return { expr, pieces: expr.filter(isString).map((t) => t.v) };
}

/** ALTER TABLE ... ENABLE|DISABLE ROW LEVEL SECURITY: [{ action, table: { schema, name } }] for one statement. */
export function rlsActions(toks) {
  if (!seq(toks, 0, 'alter', 'table')) return [];
  let i = 2;
  if (seq(toks, i, 'if', 'exists')) i += 2;
  if (W(toks[i], 'only')) i++;
  const q = qname(toks, i);
  if (!q) return [];
  const out = [];
  for (let j = q.next; j < toks.length; j++) {
    for (const action of ['enable', 'disable']) if (seq(toks, j, action, 'row', 'level', 'security')) out.push({ action, table: { schema: q.schema, name: q.name } });
  }
  return out;
}

/** The "end loop" of the loop whose "loop" word is at i. A nested loop stops the search: a readable loop holds only EXECUTE. */
function loopEnd(toks, i) {
  for (let j = i + 1; j < toks.length; j++) {
    if (seq(toks, j, 'end', 'loop')) return { bodyEnd: j, next: j + 2 };
    if (W(toks[j], 'loop')) return null;
  }
  return null;
}

/** 'a', 'b' (with or without casts) as ['a', 'b'], else null. */
function literalList(toks) {
  const items = splitCommas(toks).map((x) => (x.length > 1 && P(x[1], ':') ? x.slice(0, 1) : x));
  return items.length && items.every((x) => x.length === 1 && x[0].k === 's') ? items.map((x) => x[0].v) : null;
}

/** array['a','b'] or a variable that was given such a value: the names, else null. */
function arrayValue(toks, arrays) {
  let t = toks;
  const cast = t.findIndex((x, k) => P(x, ':') && P(t[k + 1], ':'));
  if (cast > 0 && (cast === 1 || P(t[cast - 1], ']'))) t = t.slice(0, cast);
  if (W(t[0], 'array') && P(t[1], '[') && P(t[t.length - 1], ']')) return literalList(t.slice(2, -1));
  if (t.length === 1 && isName(t[0])) return arrays.get(t[0].v) ?? null;
  return null;
}

/** Variables that are given one literal array and nothing else: name -> items. */
function literalArrays(toks) {
  const found = new Map();
  const assigned = new Map();
  let start = 0;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (P(t, ';') || W(t, 'declare') || W(t, 'begin') || W(t, 'then') || W(t, 'loop')) { start = i + 1; continue; }
    const assigns = (P(t, ':') && P(toks[i + 1], '=')) || (W(t, 'default') || (P(t, '=') && !P(toks[i - 1], ':')));
    if (!assigns) continue;
    const name = isName(toks[start]) ? toks[start].v : null;
    if (!name || W(toks[start], 'if') || W(toks[start], 'select')) continue;
    assigned.set(name, (assigned.get(name) ?? 0) + 1);
    let at = i + (P(t, ':') ? 2 : 1);
    if (!(W(toks[at], 'array') && P(toks[at + 1], '['))) continue;
    let end = at + 2;
    while (end < toks.length && !P(toks[end], ']') && !P(toks[end], ';')) end++;
    const items = P(toks[end], ']') ? literalList(toks.slice(at + 2, end)) : null;
    if (items) found.set(name, items);
    i = end;
  }
  for (const [name, n] of assigned) if (n > 1) found.delete(name);
  return found;
}

const likeRegex = (pattern, flags) => new RegExp(`^${pattern.replace(/\\(.)|([%_])|([.*+?^${}()|[\]])/g, (m, escaped, wild, special) => (escaped ? `\\${escaped}` : wild ? (wild === '%' ? '.*' : '.') : `\\${special}`))}$`, flags);

/** One condition on the table name: (name) => boolean, or null when VSG cannot work it out. */
function nameFilter(part, arrays) {
  let i = 1;
  let not = false;
  if (W(part[i], 'not')) { not = true; i++; }
  const rest = () => part.slice(i + 1);
  const only = (test) => (not ? (n) => !test(n) : test);
  if (W(part[i], 'in') && P(part[i + 1], '(') && closing(part, i + 1) === part.length - 1) {
    const names = literalList(part.slice(i + 2, -1));
    return names ? only((n) => names.includes(n)) : null;
  }
  if ((W(part[i], 'like') || W(part[i], 'ilike')) && part[i + 1]?.k === 's' && part.length === i + 2) {
    const re = likeRegex(part[i + 1].v, part[i].v === 'ilike' ? 'i' : '');
    return only((n) => re.test(n));
  }
  if (not) return null;
  let negated = false;
  if (P(part[i], '<') && P(part[i + 1], '>')) { negated = true; i += 1; } else if (P(part[i], '!') && P(part[i + 1], '=')) { negated = true; i += 1; } else if (!P(part[i], '=')) return null;
  const value = rest();
  let names = null;
  if (value.length === 1 && value[0].k === 's') names = [value[0].v];
  else if ((W(value[0], 'any') || W(value[0], 'all')) && P(value[1], '(') && closing(value, 1) === value.length - 1) {
    if (W(value[0], 'any') === negated) return null; // "<> any" and "= all" do not mean what they look like
    names = arrayValue(value.slice(2, -1), arrays);
  }
  return names ? (n) => names.includes(n) !== negated : null;
}

/** The WHERE of a catalog query: { schemas, filters } or null when a condition cannot be worked out. */
function catalogFilter(cond, infoSchema, arrays) {
  const parts = [[]];
  let depth = 0;
  for (const t of cond) {
    if (P(t, '(')) depth++;
    else if (P(t, ')')) depth--;
    if (depth === 0 && W(t, 'and')) parts.push([]); else parts[parts.length - 1].push(t);
  }
  let schemas = null;
  const filters = [];
  for (let part of parts) {
    if (P(part[1], '.')) part = part.slice(2);
    const column = isName(part[0]) ? part[0].v : W(part[0], 'not') ? 'not' : '';
    if (column === (infoSchema ? 'table_schema' : 'schemaname') && !schemas) {
      if (P(part[1], '=') && part[2]?.k === 's' && part.length === 3) schemas = [part[2].v];
      else if (W(part[1], 'in') && P(part[2], '(') && closing(part, 2) === part.length - 1) schemas = literalList(part.slice(3, -1));
      if (!schemas) return null;
    } else if (column === (infoSchema ? 'table_name' : 'tablename')) {
      const filter = nameFilter(part, arrays);
      if (!filter) return null;
      filters.push(filter);
    } else if (infoSchema && column === 'table_type' && P(part[1], '=') && part[2]?.k === 's' && part[2].v.toUpperCase() === 'BASE TABLE' && part.length === 3) continue;
    // "only tables that do not have it yet" changes nothing about the result
    else if (!infoSchema && ((column === 'rowsecurity' && (part.length === 1 || /^(?:=|is) ?(?:false|true)$/.test(render(part.slice(1))))) || (column === 'not' && render(part.slice(1)).endsWith('rowsecurity')))) {
      if (render(part.slice(1)) === '= true' || render(part.slice(1)) === 'is true' || part.length === 1) return null;
    } else return null;
  }
  return schemas ? { schemas, filters } : null;
}

/** What a loop goes over: { names } (a literal list), { schemas, filters } (every table of a schema) or null. */
function loopSource(toks, i, head, arrays) {
  if (W(toks[i], 'foreach')) {
    if (!W(head[0], 'array')) return null;
    const names = arrayValue(head.slice(1), arrays);
    return names ? { names } : null;
  }
  let q = head;
  while (P(q[0], '(') && closing(q, 0) === q.length - 1) q = q.slice(1, -1);
  if (W(q[0], 'values')) {
    const rows = splitCommas(q.slice(1));
    const names = rows.every((r) => r.length === 3 && P(r[0], '(') && r[1].k === 's') ? rows.map((r) => r[1].v) : null;
    return names ? { names } : null;
  }
  if (!W(q[0], 'select')) return null;
  const unnest = q.findIndex((t) => W(t, 'unnest'));
  if (unnest !== -1) {
    if (!(unnest === 1 || (unnest === 3 && P(q[1], '*') && W(q[2], 'from'))) || !P(q[unnest + 1], '(')) return null;
    const close = closing(q, unnest + 1);
    const after = q.slice(close + 1);
    if (close === -1 || !(after.length === 0 || (after.length <= 2 && after.every(isName)))) return null;
    const names = arrayValue(q.slice(unnest + 2, close), arrays);
    return names ? { names } : null;
  }
  const from = q.findIndex((t) => W(t, 'from'));
  const where = q.findIndex((t) => W(t, 'where'));
  if (from < 0 || where < from) return null;
  const columns = splitCommas(q.slice(1, from)).map((c) => render(c));
  if (!columns.some((c) => c === '*' || /^(?:\w+\.)?(?:tablename|table_name)$/.test(c))) return null;
  let source = q.slice(from + 1, where);
  if (source.length && isName(source[source.length - 1]) && source.length > 1 && !P(source[source.length - 2], '.')) source = source.slice(0, -1);
  const table = render(source);
  if (!['pg_tables', 'pg_catalog.pg_tables', 'information_schema.tables'].includes(table)) return null;
  let cond = q.slice(where + 1);
  const order = cond.findIndex((t) => W(t, 'order'));
  if (order !== -1) cond = cond.slice(0, order);
  return catalogFilter(cond, table === 'information_schema.tables', arrays);
}

/** The names a loop variable stands for, for one table. */
export function loopEnv(loopVar, schema, name) {
  return new Map([[loopVar, name], [`${loopVar}.tablename`, name], [`${loopVar}.table_name`, name], [`${loopVar}.schemaname`, schema], [`${loopVar}.table_schema`, schema]]);
}

/** When every statement of the loop is readable and one turns RLS on for the loop's table: { schemas } or { tables }. */
function enableCover(loop) {
  const probe = '__vsg_loop__';
  let schema = null;
  for (const expr of loop.statements) {
    const sql = evalText(expr, loopEnv(loop.loopVar, 'public', probe));
    if (sql === null) return null;
    for (const { toks } of splitStatements(tokenize(sql))) {
      for (const a of rlsActions(toks)) {
        if (a.action === 'disable') return null;
        if (a.table.name === probe) schema = a.table.schema;
      }
    }
  }
  if (!schema) return null;
  if (loop.source.names) return { tables: loop.source.names.map((n) => `${schema}.${n}`) };
  return loop.source.filters.length ? null : { schemas: loop.source.schemas };
}

/**
 * Matches a readable loop starting at toks[i] ("for" or "foreach"): it goes over a literal list of names or over the tables of a
 * schema, and holds only EXECUTE (and RAISE) statements that use the loop variable. Returns { loop, cover, next } or null.
 *   for t in select tablename from pg_tables where schemaname = 'public' loop execute format('alter table public.%I enable row level security', t.tablename); end loop;
 *   foreach t in array array['a', 'b'] loop execute format('alter table public.%I enable row level security', t); end loop;
 */
export function matchLoop(toks, i, arrays = new Map()) {
  if (!isName(toks[i + 1]) || !W(toks[i + 2], 'in')) return null;
  const loopVar = toks[i + 1].v;
  let loopAt = -1;
  for (let j = i + 3; j < toks.length && !P(toks[j], ';'); j++) if (W(toks[j], 'loop')) { loopAt = j; break; }
  if (loopAt === -1) return null;
  const source = loopSource(toks, i, toks.slice(i + 3, loopAt), arrays);
  if (!source) return null;
  const end = loopEnd(toks, loopAt);
  if (!end) return null;
  const statements = [];
  for (const { toks: part } of splitStatements(toks.slice(loopAt + 1, end.bodyEnd))) {
    if (W(part[0], 'raise') && !W(part[1], 'exception')) continue;
    if (!W(part[0], 'execute')) return null;
    const { expr } = executeText(part.slice(1));
    // every statement must be readable once the variable has a name
    if (evalText(expr, loopEnv(loopVar, 'public', 'x')) === null) return null;
    statements.push(expr);
  }
  if (!statements.length) return null;
  if (!statements.some((expr) => evalText(expr) === null)) return null; // the loop must use its own variable
  // text joined with || over a query is left as "could not verify" for the tables it names; format() over it is read
  const joined = !source.names && statements.some((expr) => expr.some((t, k) => P(t, '|') && P(expr[k + 1], '|')));
  const loop = { loopVar, source, statements, joined };
  return { loop, cover: joined ? null : enableCover(loop), next: end.next };
}

/**
 * Walks a PL/pgSQL (or SQL) body. Returns { items, literals }. Items, in order:
 *   { kind: 'loop', loop, cover, conditional, line }  a readable loop over tables; cover is set when it turns RLS on
 *   { kind: 'sql', toks, line, conditional }     a plain statement
 *   { kind: 'execute', text, line, conditional } SQL built at run time (see executeText)
 *   { kind: 'other', toks, line, conditional }   anything else (function calls, assignments)
 * "conditional" means VSG cannot tell that the statement runs: it sits in an IF, loop, CASE or exception handler, or after an early exit.
 */
export function analyzeBody(body) {
  const toks = tokenize(String(body));
  const items = [];
  const arrays = literalArrays(toks);
  const stack = [];
  let exited = false;
  let i = 0;
  const conditional = () => exited || stack.some((b) => b.kind !== 'begin' || b.handler);
  const skipPast = (word) => {
    let depth = 0;
    for (; i < toks.length; i++) {
      if (P(toks[i], '(')) depth++;
      else if (P(toks[i], ')')) depth--;
      else if (depth <= 0 && (word === ';' ? P(toks[i], ';') : W(toks[i], word))) { i++; return; }
    }
  };
  const pop = (kind) => { const at = stack.map((b) => b.kind).lastIndexOf(kind); if (at >= 0) stack.length = at; };
  while (i < toks.length) {
    const t = toks[i];
    const word = t.k === 'w' ? t.v : '';
    if (P(t, ';')) i++;
    else if (P(t, '<') && P(toks[i + 1], '<')) { while (i < toks.length && !(P(toks[i], '>') && P(toks[i + 1], '>'))) i++; i += 2; }
    else if (word === 'declare') { while (i < toks.length && !W(toks[i], 'begin')) i++; }
    else if (word === 'begin') { stack.push({ kind: 'begin' }); i++; if (W(toks[i], 'atomic')) i++; }
    else if (word === 'exception') { const b = stack[stack.length - 1]; if (b) b.handler = true; i++; }
    else if (word === 'when') skipPast('then');
    else if (word === 'if') { stack.push({ kind: 'if' }); skipPast('then'); }
    else if (word === 'elsif' || word === 'elseif') skipPast('then');
    else if (word === 'else') i++;
    else if (word === 'case') { stack.push({ kind: 'case' }); i++; while (i < toks.length && !W(toks[i], 'when')) i++; }
    else if (word === 'end') {
      const next = toks[i + 1];
      pop(W(next, 'if') ? 'if' : W(next, 'loop') ? 'loop' : W(next, 'case') ? 'case' : 'begin');
      skipPast(';');
    } else if (word === 'for' || word === 'foreach' || word === 'while') {
      const match = word === 'while' ? null : matchLoop(toks, i, arrays);
      if (match) { items.push({ kind: 'loop', loop: match.loop, cover: match.cover, conditional: conditional(), line: t.line }); i = match.next; }
      else { stack.push({ kind: 'loop' }); skipPast('loop'); }
    } else if (word === 'loop') { stack.push({ kind: 'loop' }); i++; }
    else if (word === 'return' || word === 'raise') {
      // "return" or "raise exception" inside a condition means later statements may never run
      if ((word === 'return' && !W(toks[i + 1], 'query') && !W(toks[i + 1], 'next') && conditional()) || (word === 'raise' && W(toks[i + 1], 'exception') && conditional())) exited = true;
      skipPast(';');
    } else {
      const start = i;
      let depth = 0;
      for (; i < toks.length; i++) {
        if (P(toks[i], '(')) depth++;
        else if (P(toks[i], ')')) depth--;
        else if (depth <= 0 && P(toks[i], ';')) break;
      }
      const part = toks.slice(start, i);
      if (word === 'execute') items.push({ kind: 'execute', text: executeText(part.slice(1)), line: t.line, conditional: conditional() });
      else items.push({ kind: SQL_VERBS.has(word) ? 'sql' : 'other', toks: part, line: t.line, conditional: conditional() });
    }
  }
  return { items, literals: toks.filter(isString).map((x) => clean(x.v)) };
}

/**
 * What a DO block puts under row level security through a readable loop, or null. Returns { schemas } (every table that
 * exists at that point in these schemas) or { tables: ['schema.name', ...] }. A loop inside a condition does not count.
 */
export function doBlockRlsCover(body) {
  return analyzeBody(body).items.find((x) => x.kind === 'loop' && x.cover && !x.conditional)?.cover ?? null;
}
