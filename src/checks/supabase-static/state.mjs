// Replays SQL files into one final state, including the parts that run through DO blocks and function calls.
import { P, W, clean, closing, group, qname, splitCommas, splitStatements, tokenize } from './tokenizer.mjs';
import { callsIn } from './expr.mjs';
import { PARAM, analyzeBody, evalText, loopEnv, rlsActions } from './plpgsql.mjs';
import { applyStatement, functionsNamed, keyOf, markUnsure, selectInto, snippet } from './statements.mjs';

const DDL = new Set(['create', 'alter', 'drop', 'grant', 'revoke', 'do']);
const SQL_START = /^\s*(?:create|alter|drop|grant|revoke|insert|update|delete|select|comment|truncate|refresh|analyze|vacuum|set|with|reindex|notify)\b/i;

const analyses = new WeakMap();
export const analysisOf = (f) => {
  if (!analyses.has(f)) analyses.set(f, analyzeBody(f.body));
  return analyses.get(f);
};

/** Lowercased words of some SQL text, without comments and quoting. */
const words = (texts) => texts.flatMap((s) => tokenize(s).map((t) => (t.k === 'w' || t.k === 'q' ? t.v : ''))).filter(Boolean).join(' ');
function mentions(text) {
  const rls = /\brow level security\b/.test(text);
  const disable = /\bdisable row level security\b/.test(text) || (rls && /\bdisable\b(?! trigger)/.test(text) && !/\benable row level security\b/.test(text));
  return {
    enable: rls && (!disable || /\benable row level security\b/.test(text)),
    disable,
    policy: /\b(?:create|alter) policy\b/.test(text),
    dropPolicy: /\bdrop policy\b/.test(text),
  };
}
const literalWords = new WeakMap();
/** What the strings of an EXECUTE (or, when it only names a variable, of the whole body) say. */
function hints(item, analysis) {
  if (item.text.pieces.length) return { pieces: item.text.pieces, found: mentions(words(item.text.pieces)), sql: item.text.pieces.some((p) => SQL_START.test(p)) };
  if (!literalWords.has(analysis)) {
    const pieces = analysis.literals;
    literalWords.set(analysis, { pieces, found: mentions(words(pieces)), sql: pieces.some((p) => SQL_START.test(p)) });
  }
  return literalWords.get(analysis);
}

/** The statements inside one EXECUTE. */
const executed = (sql) => splitStatements(tokenize(sql)).map((st) => ({ st, param: st.toks.some((t) => t.v === PARAM) }));
const hasParamName = (table) => table.name === PARAM || table.schema === PARAM;

/** Does anything this function runs turn row level security on? Used for event triggers that protect new tables. */
export function enablesRls(f) {
  const { items } = analysisOf(f);
  return items.some((item) => {
    if (item.kind === 'loop') return !!item.cover || item.loop.statements.some((expr) => mentions(words(expr.filter((t) => t.k === 's' || t.k === 'd').map((t) => t.v))).enable);
    if (item.kind === 'sql') return rlsActions(item.toks).some((a) => a.action === 'enable');
    if (item.kind !== 'execute') return false;
    if (item.text.sql !== undefined) return executed(item.text.sql).some(({ st }) => rlsActions(st.toks).some((a) => a.action === 'enable'));
    return mentions(words(item.text.pieces)).enable;
  });
}

/**
 * SQL whose tables VSG cannot tell. Where it may turn protection off, protected tables become "could not verify". Where it may turn
 * protection on, an unprotected table stays unprotected (a pass would be a guess) and only remembers that such SQL was seen.
 */
function unknownRls(state, action, source) {
  for (const tbl of state.tables.values()) {
    if (action === 'disable') markUnsure(tbl, action, source);
    else if (!tbl.rls) tbl.dynamic ??= source;
  }
}

/** The tables of a readable loop: the literal list, or every table of the schemas that exists right now. */
function loopTables(state, source) {
  if (source.names) return source.names.map((name) => ({ schema: 'public', name }));
  return [...state.tables.values()]
    .filter((t) => source.schemas.includes(t.schema) && source.filters.every((f) => f(t.name)))
    .map((t) => ({ schema: t.schema, name: t.name }));
}

const MAX_UNROLLED = 5000;
/** Runs a readable loop once for each table it goes over. */
function runLoop(state, item, ctx, st, seen) {
  const { loop, cover } = item;
  const conditional = ctx.inFunction || item.conditional;
  const source = { file: ctx.file, line: st.line, source: ctx.source };
  const tables = loopTables(state, loop.source);
  if (tables.length * loop.statements.length > MAX_UNROLLED) { unknownRls(state, 'enable', source); unknownRls(state, 'disable', source); return; }
  for (const table of tables) {
    for (const expr of loop.statements) {
      const sql = evalText(expr, loopEnv(loop.loopVar, table.schema, table.name));
      if (sql === null) continue;
      for (const inner of splitStatements(tokenize(sql))) {
        // a schema written into the statement wins over the one the loop guessed for a literal list
        const uncertain = conditional || loop.joined;
        const disable = !item.conditional && rlsActions(inner.toks).length > 0 && rlsActions(inner.toks).every((a) => a.action === 'disable');
        run(state, { ...inner, line: st.line }, { ...ctx, src: sql, conditional: uncertain && !disable, outerLine: st.line }, seen);
      }
    }
  }
  if (cover && !conditional) {
    state.dynamicRlsApplied.push({ file: ctx.file, line: st.line, ...(cover.schemas ? { schemas: cover.schemas } : { tables: cover.tables.length }) });
  }
}

/** A policy made by SQL built at run time: VSG cannot read its condition. */
function dynamicPolicy(state, table, ctx, line) {
  const key = table && !hasParamName(table) ? keyOf(table.schema, table.name) : null;
  if (!state.dynamicPolicies.some((d) => d.table === key)) state.dynamicPolicies.push({ table: key, file: ctx.file, line });
}
function dynamicDrop(state, table) {
  const key = table && !hasParamName(table) ? keyOf(table.schema, table.name) : null;
  for (const p of state.policies) if (!key || p.table === key) p.conditional = true;
}

/** A statement read from SQL with placeholders: the table name (or another part) is only known while it runs. */
function placeholderStatement(state, st, ctx, line) {
  const t = st.toks;
  const source = { file: ctx.file, line, source: ctx.source };
  const rls = rlsActions(t);
  if (rls.length) {
    for (const a of rls) {
      if (!hasParamName(a.table)) {
        const tbl = state.tables.get(keyOf(a.table.schema, a.table.name));
        if (tbl) markUnsure(tbl, a.action, source);
      } else unknownRls(state, a.action, source);
    }
  } else if (t.some((x, k) => W(x, 'policy') && k < 3)) {
    const on = t.findIndex((x) => W(x, 'on'));
    const q = on === -1 ? null : qname(t, on + 1);
    if (W(t[0], 'drop')) dynamicDrop(state, q); else dynamicPolicy(state, q, ctx, line);
  } else if ((W(t[0], 'create') && t.slice(1, 5).some((x) => W(x, 'table') || W(x, 'view') || W(x, 'function'))) || t.some((x) => W(x, 'buckets'))) {
    throw new Error('creates or changes objects whose names are only known while the SQL runs');
  }
}

/** Runs the effects of a DO block or of a function the migrations call. */
function applyBody(state, analysis, ctx, st, seen) {
  const line = st.line;
  const reported = new Set(); // one entry per reason for the whole block
  const skip = (reason) => {
    if (reported.has(reason)) return;
    reported.add(reason);
    state.skipped.push({ file: ctx.file, line, reason, text: snippet(ctx.src, st).slice(0, 120) });
  };
  for (const item of analysis.items) {
    const conditional = ctx.inFunction || item.conditional;
    const source = { file: ctx.file, line, source: ctx.source };
    try {
      if (item.kind === 'loop') {
        runLoop(state, item, ctx, st, seen);
      } else if (item.kind === 'sql') {
        // a plain disable inside a called function certainly runs; everything else in a function is uncertain
        const disable = !item.conditional && rlsActions(item.toks).every((a) => a.action === 'disable') && rlsActions(item.toks).length > 0;
        const inner = { toks: item.toks, line, start: item.toks[0].pos, end: item.toks[item.toks.length - 1].end };
        run(state, inner, { ...ctx, src: ctx.body, conditional: conditional && !disable, outerLine: line }, seen);
      } else if (item.kind === 'execute') {
        // a parameter whose value the caller wrote out makes the text readable
        const text = item.text.sql === undefined || item.text.format !== undefined ? (ctx.env?.size ? evalText(item.text.expr, ctx.env) : null) ?? item.text.sql : item.text.sql;
        if (text !== undefined) {
          for (const { st: inner, param } of executed(text)) {
            if (param) { placeholderStatement(state, inner, ctx, line); continue; }
            const disable = !item.conditional && rlsActions(inner.toks).length > 0 && rlsActions(inner.toks).every((a) => a.action === 'disable');
            run(state, { ...inner, line }, { ...ctx, src: text, conditional: conditional && !disable, outerLine: line }, seen);
          }
        } else {
          const { found, sql } = hints(item, analysis);
          if (found.enable) unknownRls(state, 'enable', source);
          if (found.disable) unknownRls(state, 'disable', source);
          if (found.dropPolicy) dynamicDrop(state, null);
          if (found.policy) dynamicPolicy(state, null, ctx, line);
          if (!ctx.inFunction && !sql) skip('runs SQL that is built while it runs, which VSG cannot read');
        }
      } else callFunctions(state, item.toks, { ...ctx, source: ctx.inFunction ? ctx.source : 'DO block calling a function that' }, st, seen);
    } catch (e) {
      skip(e.message);
    }
  }
}

/** Parameter name -> value, for a call that passes only string literals. */
function argumentValues(f, call, toks) {
  const at = toks.findIndex((t, i) => (t.k === 'w' || t.k === 'q') && t.v === call.name && P(toks[i + 1], '('));
  if (at === -1 || closing(toks, at + 1) === -1) return new Map();
  const args = splitCommas(group(toks, at + 1).inner);
  const names = f.params ?? [];
  if (!args.length || args.length > names.length || !args.every((a) => a[0].k === 's' && (a.length === 1 || P(a[1], ':')))) return new Map();
  return new Map(args.map((a, i) => [names[i], a[0].v]));
}

function callFunctions(state, toks, ctx, st, seen) {
  for (const call of callsIn(toks)) {
    for (const f of functionsNamed(state, call.schema, call.name)) {
      f.called = true;
      if (seen.has(f) || seen.size > 20) continue;
      seen.add(f);
      applyBody(state, analysisOf(f), { ...ctx, inFunction: true, env: argumentValues(f, call, toks), body: f.body, source: ctx.source ?? 'call to a function that' }, st, seen);
      seen.delete(f);
    }
  }
}

/** One statement of a file, a DO block or an EXECUTE. */
function run(state, st, ctx, seen) {
  const verb = st.toks[0]?.k === 'w' ? st.toks[0].v : '';
  if (verb === 'do') {
    const body = st.toks.find((t) => t.k === 'd' || t.k === 's');
    if (!body) throw new Error('expected a DO block body');
    applyBody(state, analyzeBody(body.v), { ...ctx, body: body.v, source: 'DO block' }, st, seen);
  } else if (verb === 'select' || verb === 'call') {
    // outside a function body, "select ... into name" creates a table
    if (verb === 'select' && ctx.body === undefined) selectInto(state, st, ctx);
    callFunctions(state, st.toks, { ...ctx, source: ctx.source ?? 'call to a function that' }, st, seen);
  }
  else applyStatement(state, st, ctx);
}

/**
 * Replays one file into the state. Never throws: what cannot be read is listed in state.skipped. options.declarative marks a schema
 * file (it repeats what migrations built), options.ddlOnly a seed file (only its CREATE, ALTER, DROP, GRANT, REVOKE and DO count).
 */
export function applyMigration(state, file, src, options = {}) {
  const ctx = { file, src, conditional: false, declarative: !!options.declarative, enablesRls };
  const toks = tokenize(src);
  for (const st of splitStatements(toks)) {
    state.statements++;
    if (options.ddlOnly && !(st.toks[0]?.k === 'w' && DDL.has(st.toks[0].v))) continue;
    try {
      run(state, st, ctx, new Set());
    } catch (e) {
      state.skipped.push({ file, line: st.line, reason: clean(e.message), text: snippet(src, st).slice(0, 120) });
    }
  }
  if (toks.unterminated) state.skipped.push({ file, line: toks.at(-1)?.line ?? 1, reason: `the file ends inside a ${toks.unterminated} that is never closed`, text: '' });
}

/** After the last file: a function the migrations never call can still be run later, and may turn row level security off. */
export function finishState(state) {
  for (const f of state.functions.values()) {
    if (f.called) continue;
    const source = { file: f.file, line: f.line, source: `function ${f.schema}.${f.name}, which can be run later,` };
    const analysis = analysisOf(f);
    for (const item of analysis.items) {
      if (item.kind === 'loop') {
        for (const expr of item.loop.statements) {
          if (mentions(words(expr.filter((t) => t.k === 's' || t.k === 'd').map((t) => t.v))).disable) unknownRls(state, 'disable', source);
        }
        continue;
      }
      let actions = item.kind === 'sql' ? rlsActions(item.toks) : [];
      if (item.kind === 'execute') {
        if (item.text.sql !== undefined) actions = executed(item.text.sql).flatMap(({ st }) => rlsActions(st.toks));
        else if (hints(item, analysis).found.disable) unknownRls(state, 'disable', source);
      }
      for (const a of actions.filter((x) => x.action === 'disable')) {
        if (hasParamName(a.table)) unknownRls(state, 'disable', source);
        else {
          const tbl = state.tables.get(keyOf(a.table.schema, a.table.name));
          if (tbl) markUnsure(tbl, 'disable', source);
        }
      }
    }
  }
}
