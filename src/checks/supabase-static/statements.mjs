// Replays one SQL statement into the schema state. A statement kind that can change who reaches what is read; a kind that cannot is
// skipped knowingly; anything VSG cannot read throws, and the caller records it so the check is marked degraded.
import { P, W, bare, clean, closing, group, isName, parenPairs, qname, render, seq, splitCommas } from './tokenizer.mjs';

export const keyOf = (schema, name) => `${schema}.${name}`;
export const ROLES = ['anon', 'authenticated'];
const TABLE_PRIVS = ['select', 'insert', 'update', 'delete'];
const allPrivs = () => ({ anon: new Set(TABLE_PRIVS), authenticated: new Set(TABLE_PRIVS) });
const copyPrivs = (p) => ({ anon: new Set(p.anon), authenticated: new Set(p.authenticated) });
export const EVERYONE = ['public', ...ROLES];

/** Fresh schema state for one Supabase folder. */
export function newState() {
  return {
    tables: new Map(), policies: [], functions: new Map(), views: new Map(), buckets: new Map(), external: new Map(),
    autoRls: false, dynamicPolicies: [], dynamicRlsApplied: [], statements: 0, skipped: [], grantedSchemas: new Set(),
    defaults: { tables: allPrivs(), functions: new Set(EVERYONE) },
  };
}

export const snippet = (src, st) => clean(src.slice(st.start, Math.min(st.end, st.start + 2000)).replace(/\s+/g, ' ').slice(0, 240));
/** Where a statement is: file, line and its text. */
const at = (ctx, st) => ({ file: ctx.file, line: st.line, text: snippet(ctx.src, st) });
export const openRoles = (privs, priv) => ROLES.filter((r) => (priv ? privs[r].has(priv) : privs[r].size > 0));
function syncOpen(t) {
  t.anonOpen = t.privs.anon.size > 0;
  t.authOpen = t.privs.authenticated.size > 0;
}

// ---- row level security ----
/** enable or disable. A conditional statement only makes the table "cannot tell" when it could change the current value. */
export function setRls(tbl, action, ctx, st) {
  const on = action === 'enable';
  if (!ctx.conditional) {
    tbl.rls = on;
    if (on) tbl.everEnabled = true;
    tbl.unsure = [];
  } else markUnsure(tbl, action, { file: ctx.file, line: ctx.outerLine ?? st.line, source: ctx.source ?? 'DO block' });
}
export function markUnsure(tbl, action, source) {
  if ((action === 'enable') === tbl.rls) return; // it already has the value this would give it
  if (tbl.unsure.length < 3 && !tbl.unsure.some((u) => u.action === action && u.file === source.file && u.line === source.line)) tbl.unsure.push({ ...source, action });
}

// ---- tables ----
const CONSTRAINT_STARTS = new Set(['constraint', 'primary', 'unique', 'check', 'foreign', 'exclude']);
const TYPE_ENDS = new Set(['not', 'null', 'default', 'primary', 'references', 'unique', 'check', 'constraint', 'generated', 'collate']);

function primaryKey(toks) {
  const i = toks.findIndex((x, k) => W(x, 'primary') && W(toks[k + 1], 'key') && P(toks[k + 2], '('));
  return i === -1 ? null : splitCommas(group(toks, i + 2).inner).map((c) => c[0].v);
}

function addColumn(tbl, part) {
  if (!isName(part[0])) return;
  let end = 1;
  let depth = 0;
  while (end < part.length && !(depth === 0 && part[end].k === 'w' && TYPE_ENDS.has(part[end].v))) {
    if (P(part[end], '(')) depth++;
    else if (P(part[end], ')')) depth--;
    end++;
  }
  tbl.columns.set(part[0].v, render(bare(part.slice(1, end))).toLowerCase());
  if (part.some((x, k) => W(x, 'primary') && W(part[k + 1], 'key'))) tbl.pk = [part[0].v];
}

function createTable(state, t, i, st, ctx) {
  let ifNot = false;
  if (seq(t, i, 'if', 'not', 'exists')) { i += 3; ifNot = true; }
  const q = qname(t, i);
  if (!q) throw new Error('expected a table name');
  const key = keyOf(q.schema, q.name);
  // a schema file repeats what the migrations already built
  if ((ifNot || ctx.declarative) && state.tables.has(key)) return;
  const tbl = {
    schema: q.schema, name: q.name, rls: state.autoRls, everEnabled: state.autoRls, unsure: [],
    privs: q.schema === 'public' ? copyPrivs(state.defaults.tables) : allPrivs(),
    columns: new Map(), pk: [], columnsKnown: false, ...at(ctx, st),
  };
  syncOpen(tbl);
  if (P(t[q.next], '(')) {
    const body = group(t, q.next);
    tbl.columnsKnown = true;
    for (const part of splitCommas(body.inner)) {
      if (W(part[0], 'like')) tbl.columnsKnown = false;
      else if (part[0].k === 'w' && CONSTRAINT_STARTS.has(part[0].v)) tbl.pk = primaryKey(part) ?? tbl.pk;
      else addColumn(tbl, part);
    }
    if (t.slice(body.next).some((x) => W(x, 'inherits'))) tbl.columnsKnown = false;
  }
  state.tables.set(key, tbl);
  state.external.delete(key);
}

/** "select ... into [table] name from ..." at the top level of a file makes a new table with whatever the query returns. */
export function selectInto(state, st, ctx) {
  const t = st.toks;
  let depth = 0;
  for (let i = 1; i < t.length; i++) {
    if (P(t[i], '(')) depth++;
    else if (P(t[i], ')')) depth--;
    else if (depth === 0 && W(t[i], 'into')) {
      let j = i + 1;
      if (W(t[j], 'temp') || W(t[j], 'temporary')) return;
      if (W(t[j], 'unlogged')) j++;
      if (W(t[j], 'table')) j++;
      if (qname(t, j)) createTable(state, t, j, st, ctx);
      return;
    }
  }
}

function move(state, map, obj, schema, name) {
  const from = keyOf(obj.schema, obj.name);
  const to = keyOf(schema, name);
  map.delete(from);
  obj.schema = schema;
  obj.name = name;
  map.set(to, obj);
  if (map === state.tables) for (const p of state.policies) if (p.table === from) { p.table = to; p.schema = schema; p.tableName = name; }
}

function alterTable(state, t, i, st, ctx) {
  if (seq(t, i, 'if', 'exists')) i += 2;
  if (W(t[i], 'only')) i++;
  const q = qname(t, i);
  if (!q) throw new Error('expected a table name');
  const key = keyOf(q.schema, q.name);
  const tbl = state.tables.get(key);
  const actions = splitCommas(t.slice(q.next));
  if (!tbl) {
    const view = state.views.get(key);
    if (view) return alterView(state, view, t, q.next);
    // created outside these files: an explicit enable or disable is still a fact about it
    for (const a of actions) {
      if (ctx.conditional) continue;
      if (seq(a, 0, 'disable', 'row', 'level', 'security')) state.external.set(key, { schema: q.schema, name: q.name, rls: false, ...at(ctx, st) });
      else if (seq(a, 0, 'enable', 'row', 'level', 'security')) state.external.set(key, { schema: q.schema, name: q.name, rls: true, ...at(ctx, st) });
    }
    return undefined;
  }
  for (const a of actions) {
    if (seq(a, 0, 'enable', 'row', 'level', 'security')) setRls(tbl, 'enable', ctx, st);
    else if (seq(a, 0, 'disable', 'row', 'level', 'security')) setRls(tbl, 'disable', ctx, st);
    else if (seq(a, 0, 'rename', 'to') && isName(a[2])) move(state, state.tables, tbl, tbl.schema, a[2].v);
    else if (seq(a, 0, 'set', 'schema') && isName(a[2])) move(state, state.tables, tbl, a[2].v, tbl.name);
    else if (W(a[0], 'rename') && !W(a[1], 'constraint')) {
      const k = W(a[1], 'column') ? 2 : 1;
      if (isName(a[k]) && W(a[k + 1], 'to') && isName(a[k + 2])) {
        tbl.columns = new Map([...tbl.columns].map(([name, type]) => [name === a[k].v ? a[k + 2].v : name, type]));
        tbl.pk = tbl.pk.map((c) => (c === a[k].v ? a[k + 2].v : c));
      }
    } else if (W(a[0], 'add')) {
      let k = W(a[1], 'column') ? 2 : 1;
      if (seq(a, k, 'if', 'not', 'exists')) k += 3;
      if (a[k]?.k === 'w' && CONSTRAINT_STARTS.has(a[k].v)) tbl.pk = primaryKey(a) ?? tbl.pk;
      else addColumn(tbl, a.slice(k));
    } else if (W(a[0], 'drop') && !W(a[1], 'constraint')) {
      let k = W(a[1], 'column') ? 2 : 1;
      if (seq(a, k, 'if', 'exists')) k += 2;
      if (isName(a[k])) tbl.columns.delete(a[k].v);
    }
  }
  return undefined;
}

// ---- policies ----
/** Policy clauses starting at i: AS, FOR, TO, USING (...), WITH CHECK (...). Missing clauses are undefined. */
function policyClauses(toks, i) {
  const out = {};
  while (i < toks.length) {
    if (W(toks[i], 'as') && (W(toks[i + 1], 'permissive') || W(toks[i + 1], 'restrictive'))) { out.restrictive = toks[i + 1].v === 'restrictive'; i += 2; }
    else if (W(toks[i], 'for') && isName(toks[i + 1])) { out.cmd = toks[i + 1].v; i += 2; }
    else if (W(toks[i], 'to')) {
      i++;
      out.roles = [];
      while (isName(toks[i])) {
        out.roles.push(toks[i].v);
        i++;
        if (P(toks[i], ',')) i++; else break;
      }
    } else if (W(toks[i], 'using')) { const g = group(toks, i + 1); out.usingToks = bare(g.inner); i = g.next; }
    else if (seq(toks, i, 'with', 'check')) { const g = group(toks, i + 2); out.checkToks = bare(g.inner); i = g.next; }
    else throw new Error('a part of this policy is not understood');
  }
  if (out.usingToks) out.using = render(out.usingToks);
  if (out.checkToks) out.check = render(out.checkToks);
  return out;
}

function policyTarget(t, i) {
  if (!isName(t[i]) || !W(t[i + 1], 'on')) throw new Error('expected a policy name and ON');
  const q = qname(t, i + 2);
  if (!q) throw new Error('expected a table name');
  return { name: t[i].v, q, table: keyOf(q.schema, q.name) };
}
const findPolicy = (state, table, name) => state.policies.find((p) => p.table === table && p.name === name);
const removePolicy = (state, table, name) => { state.policies = state.policies.filter((p) => !(p.table === table && p.name === name)); };

function createPolicy(state, t, i, st, ctx) {
  const { name, q, table } = policyTarget(t, i);
  const c = policyClauses(t, q.next);
  removePolicy(state, table, name);
  state.policies.push({
    name, table, schema: q.schema, tableName: q.name, cmd: c.cmd ?? 'all', roles: c.roles ?? [], restrictive: !!c.restrictive,
    using: c.using ?? null, check: c.check ?? null, usingToks: c.usingToks ?? null, checkToks: c.checkToks ?? null,
    conditional: !!ctx.conditional, ...at(ctx, st),
  });
}

// ---- functions ----
/** Arguments without defaults (what ALTER FUNCTION accepts) and a list of their types (what tells two overloads apart). */
const TYPE_WORDS = new Set(['double', 'character', 'timestamp', 'time', 'bit', 'national']);
const TYPE_ALIASES = { int: 'integer', int4: 'integer', int2: 'smallint', int8: 'bigint', bool: 'boolean', varchar: 'character varying', float8: 'double precision', float4: 'real', decimal: 'numeric', timestamptz: 'timestamp with time zone' };
function argumentList(inner) {
  const text = [];
  const types = [];
  const params = [];
  for (const arg of splitCommas(inner)) {
    let depth = 0;
    let cut = arg.length;
    for (let j = 0; j < arg.length; j++) {
      if (P(arg[j], '(')) depth++;
      else if (P(arg[j], ')')) depth--;
      else if (depth === 0 && (W(arg[j], 'default') || P(arg[j], '='))) { cut = j; break; }
    }
    const a = bare(arg.slice(0, cut));
    if (!a.length) continue;
    text.push(render(a));
    if (W(a[0], 'out')) continue;
    let type = a.filter((x, k) => !(k === 0 && (W(x, 'in') || W(x, 'inout') || W(x, 'variadic'))));
    if (type.length > 1 && !P(type[1], '.') && !P(type[1], '(') && !P(type[1], '[') && !(type[0].k === 'w' && TYPE_WORDS.has(type[0].v))) { params.push(type[0].v); type = type.slice(1); } else params.push(null);
    const written = render(bare(type)).toLowerCase().replace(/^(?:public|pg_catalog)\./, '');
    types.push(written.replace(/^[a-z0-9_]+/, (word) => TYPE_ALIASES[word] ?? word));
  }
  return { args: text.join(', '), sig: types.join(','), params };
}

export const functionsNamed = (state, schema, name) => [...state.functions.values()].filter((f) => f.schema === schema && f.name === name);
/** The overloads a statement names: by argument types when it gives a list, else every function of that name. */
function targets(state, t, q) {
  const all = functionsNamed(state, q.schema, q.name);
  if (!P(t[q.next], '(')) return { list: all, next: q.next };
  const g = group(t, q.next);
  const { sig } = argumentList(g.inner);
  const exact = all.filter((f) => f.sig === sig);
  return { list: exact.length ? exact : all, next: g.next };
}

function createFunction(state, t, i, st, ctx) {
  const q = qname(t, i);
  if (!q || !P(t[q.next], '(')) throw new Error('expected a function name and argument list');
  const g = group(t, q.next);
  const { args, sig, params } = argumentList(g.inner);
  const rest = t.slice(g.next);
  let returns = '';
  let definer = false;
  let searchPath = false;
  let body = null;
  for (let j = 0; j < rest.length; j++) {
    if (W(rest[j], 'returns') && !returns) {
      for (let k = j + 1; k < rest.length && k < j + 40 && !['language', 'as', 'security', 'stable', 'volatile', 'immutable', 'set', 'begin', 'return'].includes(rest[k].k === 'w' ? rest[k].v : ''); k++) returns += `${rest[k].v} `;
    } else if (seq(rest, j, 'security', 'definer')) definer = true;
    else if (seq(rest, j, 'security', 'invoker')) definer = false;
    else if (W(rest[j], 'set') && isName(rest[j + 1]) && rest[j + 1].v === 'search_path') searchPath = true;
    else if (W(rest[j], 'as') && (rest[j + 1]?.k === 'd' || rest[j + 1]?.k === 's')) body = rest[j + 1].v;
    else if (W(rest[j], 'return') || W(rest[j], 'begin')) { body ??= render(rest.slice(j)); break; }
  }
  const key = `${keyOf(q.schema, q.name)}(${sig})`;
  // replacing a function keeps who may execute it
  const exec = state.functions.get(key)?.exec ?? new Set(state.defaults.functions);
  state.functions.set(key, { schema: q.schema, name: q.name, definer, searchPath, args, sig, params, returns: returns.trim(), exec, body: body ?? '', ...at(ctx, st) });
}

function alterFunction(state, t, i) {
  const q = qname(t, i);
  if (!q) throw new Error('expected a function name');
  const { list, next } = targets(state, t, q);
  for (const f of list) {
    for (let j = next; j < t.length; j++) {
      if (seq(t, j, 'security', 'definer')) f.definer = true;
      else if (seq(t, j, 'security', 'invoker')) f.definer = false;
      else if (W(t[j], 'set') && isName(t[j + 1]) && t[j + 1].v === 'search_path') f.searchPath = true;
      else if (W(t[j], 'reset') && isName(t[j + 1]) && (t[j + 1].v === 'search_path' || t[j + 1].v === 'all')) f.searchPath = false;
      else if ((seq(t, j, 'rename', 'to') || seq(t, j, 'set', 'schema')) && isName(t[j + 2])) {
        state.functions.delete(`${keyOf(f.schema, f.name)}(${f.sig})`);
        if (W(t[j], 'rename')) f.name = t[j + 2].v; else f.schema = t[j + 2].v;
        state.functions.set(`${keyOf(f.schema, f.name)}(${f.sig})`, f);
      }
    }
  }
}

// ---- views ----
const FROM_SKIP = new Set(['extract', 'substring', 'trim', 'overlay']);
const NOT_ALIAS = new Set(['where', 'group', 'order', 'join', 'left', 'right', 'inner', 'full', 'cross', 'on', 'using', 'union', 'limit', 'natural', 'having', 'window',
  'offset', 'for', 'tablesample', 'except', 'intersect', 'fetch', 'with']);
const ROW_FUNCTIONS = new Set(['generate_series', 'unnest', 'jsonb_array_elements', 'jsonb_array_elements_text', 'json_array_elements', 'json_array_elements_text',
  'regexp_split_to_table', 'string_to_table', 'jsonb_each', 'json_each', 'jsonb_each_text', 'jsonb_object_keys', 'jsonb_to_recordset', 'json_to_recordset']);

/** The tables and views a query reads: { refs: [{ schema, name }], unreadable }. */
export function queryRefs(q) {
  const refs = [];
  let unreadable = !(q[0] && (W(q[0], 'select') || W(q[0], 'with') || W(q[0], 'table') || W(q[0], 'values') || P(q[0], '(')));
  const ctes = new Set();
  const pairs = parenPairs(q);
  const close = (i) => pairs.get(i) ?? -1;
  for (let i = 0; i < q.length; i++) {
    if (!isName(q[i])) continue;
    let k = i + 1;
    if (P(q[k], '(')) { const c = close(k); if (c === -1) continue; k = c + 1; }
    if (!W(q[k], 'as')) continue;
    k++;
    if (W(q[k], 'not')) k++;
    if (W(q[k], 'materialized')) k++;
    if (P(q[k], '(') && (W(q[k + 1], 'select') || W(q[k + 1], 'with'))) ctes.add(q[i].v);
  }
  const calls = []; // for each open parenthesis: is it the argument list of extract() and friends
  const item = (i) => {
    if (W(q[i], 'lateral')) i++;
    if (W(q[i], 'only')) i++;
    if (P(q[i], '(')) {
      const c = close(i);
      return c === -1 ? q.length : c + 1; // the main loop reads what is inside
    }
    const n = qname(q, i);
    if (!n) { unreadable = true; return i; }
    if (P(q[n.next], '(')) {
      if (!ROW_FUNCTIONS.has(n.name)) unreadable = true;
      return close(n.next) + 1 || q.length;
    }
    if (!(n.next === i + 1 && ctes.has(n.name))) refs.push({ schema: n.schema, name: n.name });
    return n.next;
  };
  for (let i = 0; i < q.length; i++) {
    if (P(q[i], '(')) { calls.push(q[i - 1]?.k === 'w' && FROM_SKIP.has(q[i - 1].v)); continue; }
    if (P(q[i], ')')) { calls.pop(); continue; }
    const from = W(q[i], 'from') && !W(q[i - 1], 'distinct') && !calls[calls.length - 1];
    if (!from && !W(q[i], 'join') && !(i === 0 && W(q[i], 'table'))) continue;
    let k = i + 1;
    for (;;) {
      k = item(k);
      // skip the alias, then continue with a comma-separated next table
      if (W(q[k], 'as')) k++;
      if (isName(q[k]) && !(q[k].k === 'w' && NOT_ALIAS.has(q[k].v))) k++;
      if (P(q[k], '(')) k = close(k) + 1 || q.length;
      if (!P(q[k], ',')) break;
      k++;
    }
  }
  return { refs, unreadable };
}

/** Value of a reloption such as security_invoker inside an option list; null when the option is absent. */
function optionValue(inner, name) {
  const i = inner.findIndex((t) => isName(t) && t.v === name);
  if (i === -1) return null;
  return P(inner[i + 1], '=') ? truthy(inner[i + 2]) : true; // an option without a value means true
}

function createView(state, t, i, st, ctx, materialized) {
  if (seq(t, i, 'if', 'not', 'exists')) i += 3;
  const q = qname(t, i);
  if (!q) throw new Error('expected a view name');
  let depth = 0;
  let invoker = false;
  let query = null;
  for (let j = q.next; j < t.length; j++) {
    if (P(t[j], '(')) depth++;
    else if (P(t[j], ')')) depth--;
    else if (depth === 0 && W(t[j], 'as')) { query = t.slice(j + 1); break; }
    else if (depth === 0 && W(t[j], 'with') && P(t[j + 1], '(')) invoker = optionValue(group(t, j + 1).inner, 'security_invoker') === true;
  }
  if (!query) throw new Error('expected AS and a query');
  const key = keyOf(q.schema, q.name);
  const { refs, unreadable } = queryRefs(query);
  for (const r of refs) r.object = state.tables.get(keyOf(r.schema, r.name)) ?? state.views.get(keyOf(r.schema, r.name)) ?? null;
  const privs = state.views.get(key)?.privs ?? (q.schema === 'public' ? copyPrivs(state.defaults.tables) : allPrivs());
  state.views.set(key, { schema: q.schema, name: q.name, invoker: !materialized && invoker, materialized, refs, unreadable, privs, ...at(ctx, st) });
}

function alterView(state, v, t, k) {
  if ((seq(t, k, 'rename', 'to') || seq(t, k, 'set', 'schema')) && isName(t[k + 2])) {
    move(state, state.views, v, W(t[k], 'rename') ? v.schema : t[k + 2].v, W(t[k], 'rename') ? t[k + 2].v : v.name);
  } else if (W(t[k], 'set') && P(t[k + 1], '(')) {
    const val = optionValue(group(t, k + 1).inner, 'security_invoker');
    if (val !== null) v.invoker = val;
  } else if (W(t[k], 'reset') && P(t[k + 1], '(')) {
    if (group(t, k + 1).inner.some((x) => isName(x) && x.v === 'security_invoker')) v.invoker = false;
  }
}

// ---- create, alter, drop ----
// Kinds that cannot change who reaches which rows or files.
const HARMLESS = new Set(['index', 'extension', 'type', 'domain', 'sequence', 'trigger', 'aggregate', 'operator', 'cast', 'collation', 'server', 'publication', 'subscription',
  'role', 'user', 'group', 'language', 'statistics', 'text', 'conversion', 'rule', 'transform', 'access', 'tablespace', 'database', 'system', 'large']);

function createStatement(state, st, ctx) {
  const t = st.toks;
  let i = 1;
  if (seq(t, i, 'or', 'replace')) i += 2;
  let materialized = false;
  let temporary = false;
  while (t[i]?.k === 'w' && ['global', 'local', 'temp', 'temporary', 'unlogged', 'recursive', 'trusted', 'unique', 'constraint', 'materialized'].includes(t[i].v)) {
    if (t[i].v === 'temp' || t[i].v === 'temporary') temporary = true;
    if (t[i].v === 'materialized') materialized = true;
    i++;
  }
  if (temporary) return; // temporary objects are not exposed
  const kind = t[i]?.k === 'w' ? t[i].v : '';
  i++;
  if (kind === 'table') createTable(state, t, i, st, ctx);
  else if (kind === 'policy') createPolicy(state, t, i, st, ctx);
  else if (kind === 'function' || kind === 'procedure') createFunction(state, t, i, st, ctx);
  else if (kind === 'view') createView(state, t, i, st, ctx, materialized);
  else if (kind === 'schema') {
    if (t.slice(i).some((x) => W(x, 'table') || W(x, 'view') || W(x, 'grant'))) throw new Error('objects created inside CREATE SCHEMA are not read');
  } else if (kind === 'event' && W(t[i], 'trigger')) {
    // an event trigger that runs a function which enables RLS covers tables created afterwards
    const j = t.findIndex((x, k) => k > i && W(x, 'execute') && (W(t[k + 1], 'function') || W(t[k + 1], 'procedure')));
    const q = j === -1 ? null : qname(t, j + 2);
    if (q && functionsNamed(state, q.schema, q.name).some((f) => ctx.enablesRls(f))) state.autoRls = true;
  } else if (!HARMLESS.has(kind) && !(kind === 'foreign' && W(t[i], 'data'))) throw new Error(`VSG does not read CREATE ${kind.toUpperCase() || 'this'} statements`);
}

function defaultPrivileges(state, t) {
  const grantAt = t.findIndex((x) => W(x, 'grant') || W(x, 'revoke'));
  if (grantAt === -1) return;
  const inSchema = t.slice(0, grantAt).findIndex((x) => W(x, 'schema'));
  if (inSchema !== -1 && t[inSchema + 1]?.v !== 'public') {
    if (W(t[grantAt], 'grant') && t.some((x) => isName(x) && ROLES.includes(x.v))) state.grantedSchemas.add(t[inSchema + 1]?.v);
    return;
  }
  const grant = W(t[grantAt], 'grant');
  const on = t.findIndex((x, k) => k > grantAt && W(x, 'on'));
  const to = t.findIndex((x, k) => k > on && W(x, grant ? 'to' : 'from'));
  if (on === -1 || to === -1) return;
  const privs = t.slice(grantAt + 1, on).filter((x) => x.k === 'w').map((x) => x.v);
  const roles = t.slice(to + 1).filter(isName).map((x) => x.v);
  if (W(t[on + 1], 'tables')) changeTablePrivs(state.defaults.tables, grant, privs, roles);
  else if (W(t[on + 1], 'functions') || W(t[on + 1], 'routines')) changeExec(state.defaults.functions, grant, roles);
}

function alterStatement(state, st, ctx) {
  const t = st.toks;
  let i = 1;
  if (seq(t, i, 'default', 'privileges')) return defaultPrivileges(state, t);
  if (W(t[i], 'materialized')) i++;
  const kind = t[i]?.k === 'w' ? t[i].v : '';
  i++;
  if (kind === 'table') return alterTable(state, t, i, st, ctx);
  if (kind === 'policy') {
    const { name, q, table } = policyTarget(t, i);
    const p = findPolicy(state, table, name);
    if (!p) return undefined;
    if (seq(t, q.next, 'rename', 'to') && isName(t[q.next + 2])) { p.name = t[q.next + 2].v; return undefined; }
    const c = policyClauses(t, q.next);
    for (const field of ['roles', 'using', 'check', 'usingToks', 'checkToks']) if (c[field]) p[field] = c[field];
    Object.assign(p, at(ctx, st), ctx.conditional ? { conditional: true } : {});
    return undefined;
  }
  if (kind === 'function' || kind === 'procedure' || kind === 'routine') return alterFunction(state, t, i);
  if (kind === 'view') {
    if (seq(t, i, 'if', 'exists')) i += 2;
    const q = qname(t, i);
    if (!q) throw new Error('expected a view name');
    const v = state.views.get(keyOf(q.schema, q.name));
    return v ? alterView(state, v, t, q.next) : undefined;
  }
  if (kind === 'schema') {
    if (t.some((x) => W(x, 'rename'))) throw new Error('renaming a schema is not read');
    return undefined;
  }
  if (!HARMLESS.has(kind) && kind !== 'event' && kind !== 'foreign') throw new Error(`VSG does not read ALTER ${kind.toUpperCase() || 'this'} statements`);
  return undefined;
}

function dropNames(t, i, fn) {
  if (seq(t, i, 'if', 'exists')) i += 2;
  for (;;) {
    const q = qname(t, i);
    if (!q) throw new Error('expected a name');
    const argsAt = q.next;
    i = q.next;
    if (P(t[i], '(')) i = group(t, i).next; // function argument list
    fn(q, argsAt);
    if (P(t[i], ',')) i++; else break;
  }
}

function dropTable(state, key) {
  const tbl = state.tables.get(key);
  state.tables.delete(key);
  state.external.delete(key);
  state.policies = state.policies.filter((p) => p.table !== key);
  // only CASCADE can drop a table that a view reads, and it takes the view with it
  if (tbl) for (const [k, v] of state.views) if (v.refs.some((r) => r.object === tbl)) state.views.delete(k);
}

function dropStatement(state, st) {
  const t = st.toks;
  let i = 1;
  if (W(t[i], 'materialized')) i++;
  const kind = t[i]?.k === 'w' ? t[i].v : '';
  i++;
  if (kind === 'table') dropNames(t, i, (q) => dropTable(state, keyOf(q.schema, q.name)));
  else if (kind === 'view') dropNames(t, i, (q) => state.views.delete(keyOf(q.schema, q.name)));
  else if (kind === 'function' || kind === 'procedure' || kind === 'routine') {
    dropNames(t, i, (q) => { for (const f of targets(state, t, q).list) state.functions.delete(`${keyOf(f.schema, f.name)}(${f.sig})`); });
  } else if (kind === 'policy') {
    if (seq(t, i, 'if', 'exists')) i += 2;
    const { name, table } = policyTarget(t, i);
    removePolicy(state, table, name);
  } else if (kind === 'schema') {
    dropNames(t, i, (q) => {
      for (const [key, x] of state.tables) if (x.schema === q.name) dropTable(state, key);
      for (const map of [state.views, state.functions]) for (const [key, x] of map) if (x.schema === q.name) map.delete(key);
    });
  } else if (kind === 'event') state.autoRls = false;
  else if (!HARMLESS.has(kind) && kind !== 'foreign' && kind !== 'owned') throw new Error(`VSG does not read DROP ${kind.toUpperCase() || 'this'} statements`);
}

// ---- grants ----
function changeTablePrivs(privs, grant, list, roles) {
  const which = list.includes('all') ? TABLE_PRIVS : TABLE_PRIVS.filter((p) => list.includes(p));
  for (const role of ROLES) {
    // REVOKE ... FROM public leaves the direct grants Supabase gives anon and authenticated, so only a named role closes access
    if (!roles.includes(role) && !(grant && roles.includes('public'))) continue;
    for (const p of which) if (grant) privs[role].add(p); else privs[role].delete(p);
  }
}
function changeExec(exec, grant, roles) {
  for (const role of EVERYONE) if (roles.includes(role)) { if (grant) exec.add(role); else exec.delete(role); }
}

const NOT_TABLE_TARGETS = new Set(['schema', 'sequence', 'database', 'domain', 'type', 'language', 'foreign', 'large', 'tablespace', 'parameter', 'all']);

function privilegeStatement(state, st) {
  const t = st.toks;
  const grant = W(t[0], 'grant');
  const on = t.findIndex((x) => W(x, 'on'));
  const to = t.findIndex((x, k) => k > on && W(x, grant ? 'to' : 'from'));
  if (on === -1 || to === -1) return; // granting one role to another
  const before = t.slice(1, on);
  // column lists and "grant option for" do not take table access away
  if (before.some((x) => P(x, '(') || W(x, 'option'))) return;
  const privs = before.filter((x) => x.k === 'w').map((x) => x.v);
  const roles = t.slice(to + 1).filter(isName).map((x) => x.v);
  let i = on + 1;
  const toApi = grant && roles.some((r) => EVERYONE.includes(r));
  if (toApi) {
    // a grant that names a schema, or a table in it, shows the API roles were meant to reach it
    if (W(t[i], 'schema')) for (const x of t.slice(i + 1, to)) { if (isName(x)) state.grantedSchemas.add(x.v); }
    else if (seq(t, i, 'all') && W(t[i + 3], 'schema')) for (const x of t.slice(i + 4, to)) { if (isName(x)) state.grantedSchemas.add(x.v); }
    else for (let k = i; k + 2 < to; k++) if (isName(t[k]) && P(t[k + 1], '.')) state.grantedSchemas.add(t[k].v);
  }
  const table = (x) => { changeTablePrivs(x.privs, grant, privs, roles); if (x.columns) syncOpen(x); };
  if (seq(t, i, 'all') && W(t[i + 2], 'in') && W(t[i + 3], 'schema')) {
    const schemas = new Set(t.slice(i + 4, to).filter(isName).map((x) => x.v));
    if (W(t[i + 1], 'tables')) for (const x of [...state.tables.values(), ...state.views.values()]) { if (schemas.has(x.schema)) table(x); }
    else if (W(t[i + 1], 'functions') || W(t[i + 1], 'routines')) for (const f of state.functions.values()) { if (schemas.has(f.schema)) changeExec(f.exec, grant, roles); }
    return;
  }
  if (W(t[i], 'function') || W(t[i], 'procedure') || W(t[i], 'routine')) {
    for (const part of splitCommas(t.slice(i + 1, to))) {
      const q = qname(part, 0);
      if (!q) throw new Error('expected a function name');
      for (const f of targets(state, part, q).list) changeExec(f.exec, grant, roles);
    }
    return;
  }
  if (W(t[i], 'table')) i++;
  else if (t[i]?.k === 'w' && NOT_TABLE_TARGETS.has(t[i].v)) return;
  for (const part of splitCommas(t.slice(i, to))) {
    const q = qname(part, 0);
    if (!q) continue;
    const x = state.tables.get(keyOf(q.schema, q.name)) ?? state.views.get(keyOf(q.schema, q.name));
    if (x) table(x);
  }
}

// ---- storage buckets ----
const isBuckets = (q) => q && q.schema === 'storage' && q.name === 'buckets';
const truthy = (t) => !!t && ((t.k === 'w' && ['true', 'on', 'yes', 't'].includes(t.v)) || (t.k === 'n' && t.v === '1') || (t.k === 's' && ['true', 'on', 'yes', 't', '1'].includes(t.v.toLowerCase())));
const falsy = (t) => !!t && ((t.k === 'w' && ['false', 'off', 'no', 'f'].includes(t.v)) || (t.k === 'n' && t.v === '0') || (t.k === 's' && ['false', 'off', 'no', 'f', '0'].includes(t.v.toLowerCase())));
/** true, false or null (not a literal) for a value, ignoring a ::boolean cast. */
function boolValue(toks) {
  if (!toks?.length) return null;
  if (toks.length > 1 && !P(toks[1], ':')) return null;
  return truthy(toks[0]) ? true : falsy(toks[0]) ? false : null;
}

function setBucket(state, id, isPublic, ctx, st, unknownId = false) {
  state.buckets.set(id, { id, public: ctx.conditional && isPublic !== false ? null : isPublic, unknownId, ...at(ctx, st) });
}

function insertStatement(state, st, ctx) {
  const t = st.toks;
  if (!W(t[1], 'into')) return;
  const q = qname(t, 2);
  if (!isBuckets(q)) return;
  if (!P(t[q.next], '(')) throw new Error('expected a column list');
  const cols = group(t, q.next);
  let i = cols.next;
  if (seq(t, i, 'overriding')) i += 3;
  if (!W(t[i], 'values')) throw new Error('only INSERT ... VALUES into storage.buckets is read');
  i++;
  const names = splitCommas(cols.inner).map((c) => c[0]?.v ?? '');
  const pub = names.indexOf('public');
  const idCol = names.includes('id') ? names.indexOf('id') : names.indexOf('name');
  const rows = [];
  while (P(t[i], '(')) {
    const g = group(t, i);
    const vals = splitCommas(g.inner);
    const id = vals[idCol]?.[0]?.k === 's' && (vals[idCol].length === 1 || P(vals[idCol][1], ':')) ? clean(vals[idCol][0].v) : null;
    rows.push({ id, public: pub < 0 || W(vals[pub]?.[0], 'default') ? false : boolValue(vals[pub]) });
    i = g.next;
    if (P(t[i], ',')) i++; else break;
  }
  if (!rows.length) throw new Error('expected a list of values');
  const conflict = t.findIndex((x, k) => k >= i && W(x, 'on') && W(t[k + 1], 'conflict'));
  const update = conflict === -1 ? -1 : t.findIndex((x, k) => k > conflict && W(x, 'update') && W(t[k + 1], 'set'));
  let replace; // what an existing bucket's public flag becomes; undefined keeps it
  if (update !== -1) {
    for (const part of splitCommas(t.slice(update + 2))) {
      if (!W(part[0], 'public') || !P(part[1], '=')) continue;
      replace = W(part[2], 'excluded') && W(part[4], 'public') ? 'excluded' : boolValue(part.slice(2));
    }
  }
  for (const row of rows) {
    const id = row.id ?? `(a bucket listed at ${ctx.file}:${st.line})`;
    const old = state.buckets.get(id);
    if (old && conflict !== -1) {
      if (replace !== undefined) setBucket(state, id, replace === 'excluded' ? row.public : replace, ctx, st, old.unknownId);
    } else setBucket(state, id, row.public, ctx, st, row.id === null);
  }
}

function updateStatement(state, st, ctx) {
  const t = st.toks;
  const q = qname(t, W(t[1], 'only') ? 2 : 1);
  if (!isBuckets(q)) return;
  const setAt = t.findIndex((x, k) => k >= q.next && W(x, 'set'));
  if (setAt === -1) throw new Error('expected SET');
  const whereAt = t.findIndex((x, k) => k > setAt && W(x, 'where'));
  const part = splitCommas(t.slice(setAt + 1, whereAt === -1 ? t.length : whereAt)).find((p) => W(p[0], 'public') && P(p[1], '='));
  if (!part) return;
  const value = boolValue(part.slice(2));
  let ids = null; // null: every bucket; []: a condition VSG cannot read
  if (whereAt !== -1) {
    const w = t.slice(whereAt + 1);
    const byId = isName(w[0]) && ['id', 'name'].includes(w[0].v);
    const simple = byId && ((P(w[1], '=') && w[2]?.k === 's' && w.length === 3) || (W(w[1], 'in') && P(w[2], '(') && closing(w, 2) === w.length - 1));
    ids = simple ? w.filter((x) => x.k === 's').map((x) => clean(x.v)) : [];
  }
  if (ids === null) for (const [id, b] of state.buckets) setBucket(state, id, value, ctx, st, b.unknownId);
  else if (!ids.length) { if (value !== false) setBucket(state, `(buckets matched by the condition at ${ctx.file}:${st.line})`, value, ctx, st, true); }
  else for (const id of ids) setBucket(state, id, value, ctx, st);
}

function deleteStatement(state, st) {
  const t = st.toks;
  if (!W(t[1], 'from')) return;
  const q = qname(t, 2);
  if (!isBuckets(q)) return;
  const w = t.findIndex((x) => W(x, 'where'));
  if (w === -1) { state.buckets.clear(); return; }
  if (isName(t[w + 1]) && ['id', 'name'].includes(t[w + 1].v)) for (const x of t.slice(w + 2)) if (x.k === 's') state.buckets.delete(clean(x.v));
}

// Statements that move data, manage a session or maintain the database.
// A statement VSG does not know only matters when it could change who reaches what.
const COULD_PROTECT = new Set(['create', 'alter', 'drop', 'grant', 'revoke', 'policy', 'function', 'security', 'disable', 'schema']);
const IGNORED_VERBS = new Set(['merge', 'table', 'comment', 'truncate', 'copy', 'set', 'reset', 'show', 'begin', 'commit', 'rollback', 'end', 'savepoint', 'release', 'start', 'abort',
  'analyze', 'analyse', 'vacuum', 'reindex', 'cluster', 'lock', 'notify', 'listen', 'unlisten', 'security', 'refresh', 'explain', 'values', 'discard', 'deallocate',
  'prepare', 'execute', 'fetch', 'close', 'move', 'checkpoint', 'load', 'declare', 'perform', 'reassign', 'import']);

/**
 * Applies one statement other than DO, SELECT and CALL (state.mjs handles those). ctx: { file, src, conditional, declarative, enablesRls }.
 * Throws when the statement could matter and cannot be read.
 */
export function applyStatement(state, st, ctx) {
  const t = st.toks;
  const verb = t[0]?.k === 'w' ? t[0].v : '';
  if (verb === 'create') createStatement(state, st, ctx);
  else if (verb === 'alter') alterStatement(state, st, ctx);
  else if (verb === 'drop') dropStatement(state, st);
  else if (verb === 'grant' || verb === 'revoke') privilegeStatement(state, st);
  else if (verb === 'insert') insertStatement(state, st, ctx);
  else if (verb === 'update') updateStatement(state, st, ctx);
  else if (verb === 'delete') deleteStatement(state, st);
  else if (verb === 'with') {
    if (t.some((x, k) => W(x, 'storage') && W(t[k + 2], 'buckets'))) throw new Error('a WITH statement that changes storage.buckets is not read');
  } else if (!IGNORED_VERBS.has(verb) && !P(t[0], '(') && t.some((x) => x.k === 'w' && COULD_PROTECT.has(x.v))) throw new Error('VSG does not know this statement');
}
