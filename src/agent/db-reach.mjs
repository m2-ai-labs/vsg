// What a browser can do straight to the database, according to VSG's static model of the Supabase SQL: for each table the API shows, who
// may read, add, change and delete rows, under which rule, and which of its columns look like ones a server sets itself.
import { projectFiles } from '../checks/_lib/source.mjs';
import { isReferenceCopy, migrationStates, rlsStatus } from '../checks/supabase-static/index.mjs';
import { codeSpan } from './text.mjs';

const COMMANDS = ['select', 'insert', 'update', 'delete'];
const WORD = { select: 'read', insert: 'add', update: 'change', delete: 'delete' };
const ROLE = { anon: 'a visitor', authenticated: 'a signed-in user' };
/** Names that usually hold a decision of the server. A hint for the reader, never a finding. */
const SERVER_COLUMN = /(?:^|_)(?:owner|user|org|organization|team|tenant|account|customer|subscription|price|amount|total|cost|currency|discount|role|admin|status|state|paid|unlocked|locked|plan|tier|priority|credits?|balance|quota|limit|usage|count|attempts?|retries|expir\w*|valid_until|trial\w*|approved|verified|confirmed|token|secret|hash|stripe\w*|payment\w*)(?:_|$)/i;
const snake = (name) => name.replace(/([a-z0-9])([A-Z])/g, '$1_$2');
const MAX_TABLES = 200;
const shorten = (s) => { const t = String(s ?? '').replace(/\s+/g, ' ').trim(); return t.length > 300 ? `${t.slice(0, 300)}...` : t; };

const covers = (p, cmd) => p.cmd === 'all' || p.cmd === cmd;
const isFor = (p, role) => p.roles.length === 0 || p.roles.includes('public') || p.roles.includes(role);

/** [{ table, file, line, rls, access: { select: [{ who, rules }] }, columns, serverColumns, columnsKnown }] and the callable functions. */
export function databaseReach({ repo, out }) {
  const tables = [];
  const functions = [];
  for (const { dir, state } of migrationStates(repo, projectFiles({ repo, out }))) {
    if (isReferenceCopy(dir)) continue;
    for (const [key, t] of state.tables) {
      if (t.schema !== 'public' && !state.grantedSchemas.has(t.schema)) continue;
      const rls = rlsStatus(t);
      const access = {};
      for (const cmd of COMMANDS) {
        access[cmd] = Object.keys(ROLE).filter((role) => t.privs[role].has(cmd)).flatMap((role) => {
          if (rls === 'disabled') return [{ who: ROLE[role], rules: ['every row: row rules are off'] }];
          const rules = state.policies.filter((p) => p.table === key && covers(p, cmd) && isFor(p, role)).map((p) => {
            // the row as it is now, and the row as it will be: an update without a second rule reuses the first
            const now = cmd === 'insert' ? null : p.using;
            const next = cmd === 'insert' || cmd === 'update' ? p.check ?? (cmd === 'update' ? p.using : null) : null;
            return `${p.restrictive ? 'and only if ' : ''}${[now && `existing row: ${shorten(now)}`, next && `new row: ${shorten(next)}`].filter(Boolean).join('; ') || 'no condition'} (${p.name}, ${p.file}:${p.line})`;
          });
          // only restrictive rules, or none at all: nothing is let through
          return rules.some((r) => !r.startsWith('and only if ')) ? [{ who: ROLE[role], rules }] : rls === 'unknown' ? [{ who: ROLE[role], rules: ['VSG cannot tell whether row rules are on'] }] : [];
        });
      }
      const columns = [...t.columns.keys()];
      tables.push({ table: key, file: t.file, line: t.line, rls, access, columns, serverColumns: columns.filter((c) => SERVER_COLUMN.test(snake(c))), columnsKnown: t.columnsKnown });
    }
    for (const f of state.functions.values()) {
      const who = Object.keys(ROLE).filter((r) => f.exec.has(r) || f.exec.has('public')).map((r) => ROLE[r]);
      if (who.length && f.schema === 'public') functions.push({ name: `${f.schema}.${f.name}`, file: f.file, line: f.line, who, definer: f.definer });
    }
  }
  return { tables, functions };
}

/** The model as lines for a brief, or null when the project has no Supabase SQL. */
export function reachLines({ tables, functions }) {
  if (!tables.length && !functions.length) return null;
  const lines = [];
  for (const t of tables.slice(0, MAX_TABLES)) {
    const open = COMMANDS.filter((c) => t.access[c].length);
    lines.push(`- ${codeSpan(t.table)} (${codeSpan(`${t.file}:${t.line}`)}), row rules ${{ enabled: 'on', disabled: 'OFF', unknown: 'not clear' }[t.rls]}${open.length ? '' : ': the browser can do nothing with it'}`);
    for (const cmd of open) {
      // both roles under the same rules are said once
      const groups = new Map();
      for (const a of t.access[cmd]) { const k = a.rules.join('\n'); groups.set(k, { who: [...(groups.get(k)?.who ?? []), a.who], rules: a.rules }); }
      for (const g of groups.values()) lines.push(`  - ${WORD[cmd]}: ${g.who.join(' and ')}, ${g.rules.map(codeSpan).join(' or ')}`);
    }
    if (t.access.insert.length || t.access.update.length) {
      lines.push(`  - columns: ${t.columns.map(codeSpan).join(', ') || 'not known'}${t.columnsKnown ? '' : ' (there may be more)'}`);
      if (t.serverColumns.length) lines.push(`  - columns whose names suggest that only the server should set them: ${t.serverColumns.map(codeSpan).join(', ')}`);
    }
  }
  if (tables.length > MAX_TABLES) lines.push(`- ...and ${tables.length - MAX_TABLES} more tables. Read the SQL files for them.`);
  if (functions.length) {
    lines.push('- Database functions that can be called directly:');
    for (const f of functions.slice(0, 100)) lines.push(`  - ${codeSpan(f.name)} (${codeSpan(`${f.file}:${f.line}`)}): ${f.who.join(' and ')}${f.definer ? '; runs with its owner\'s rights, so table rules do not apply inside it' : ''}`);
  }
  return lines;
}
