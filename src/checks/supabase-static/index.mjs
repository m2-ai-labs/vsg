// supabase-static: static analysis of the SQL under supabase/ (final state across migrations and schema files) plus an
// optional import of the Supabase security advisors. Pure Node: no external tool. Reads the repository only.
import { parseSource, walk } from '../_lib/js-ast.mjs';
import { projectFiles, readText } from '../_lib/source.mjs';
import { isTestPath } from '../_lib/test-files.mjs';
import { importAdvisors } from './advisor.mjs';
import { isReferenceCopy, migrationStates, rlsStatus, usesSupabase } from './project.mjs';
import { EXPOSED_SCHEMAS, analyzeState } from './rules.mjs';
import { tokenize } from './tokenizer.mjs';

export { ADVISOR_URL, mapAdvisorLints } from './advisor.mjs';
export { isReferenceCopy, migrationStates, rlsStatus };

export const id = 'supabase-static';
export const title = 'Supabase migrations: row level security, policies, views, definer functions and storage buckets';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];
export const timeoutSec = 300;

/** What would let VSG decide its own open questions about tables. */
const SAVE_SCHEMA = 'put the SQL that creates your tables in supabase/migrations/ (or supabase/schema.sql) inside this project, or save the live schema there with "supabase db pull", then run VSG again. VSG reads it only from the project folder.';
const DOCS = 'https://supabase.com/docs/guides/database/postgres/row-level-security';
const CHECK_SQL = "select tablename, rowsecurity from pg_tables where schemaname = 'public';";
const PROJECT_SUBJECT = 'project:supabase-database';
const UNSEEN_SUBJECT = 'project:supabase-tables-without-sql';

export function applies(ctx) {
  // stack detection looks for a dependency, config.toml or migrations; a project may hold only schema files
  if (ctx.detection.supabase || (ctx.repo && projectFiles(ctx).some((f) => /(^|\/)supabase\/(?:schema\.sql$|schemas\/.+\.sql$)/i.test(f)))) return true;
  return { applies: false, reason: 'Supabase is not used in this repository' };
}

// ---- projects with no SQL to read ----
const CODE_FILE = /\.(?:js|jsx|ts|tsx|mjs)$/;
const FROM_CALL = /\.from\(\s*(['"])([A-Za-z_][\w$-]*)\1\s*\)/g;
const SCHEMA_CALL = /\.schema\(\s*(['"])([A-Za-z_]\w*)\1\s*\)/g;
/** Schemas Supabase keeps for itself: the code may name them, the API does not serve their tables to visitors. */
const INTERNAL_SCHEMA = /^(?:auth|storage|extensions|vault|net|cron|realtime|information_schema|pg_.*)$/;
/** Buffer.from, Array.from and storage.from (a file bucket) are not tables. */
const NOT_A_TABLE = /(?:\bBuffer|Array|\bstorage|\bReadable|\bObservable)\s*\??$/;

/**
 * The `.from('name')` calls a file really makes. A comment, or a string holding code the app writes for somebody else, names no table of
 * this app. A file that cannot be parsed is read as text.
 */
function tableCalls(src, file) {
  const found = [...src.matchAll(FROM_CALL)].filter((m) => !NOT_A_TABLE.test(src.slice(Math.max(0, m.index - 40), m.index).trimEnd()));
  const ast = found.length ? parseSource(src, file)?.ast : null;
  if (!ast) return found;
  const text = (ast.comments ?? []).map((c) => [c.start, c.end]);
  walk(ast, (node) => { if (node.type === 'StringLiteral' || node.type === 'TemplateElement') text.push([node.start, node.end]); return true; });
  return found.filter((m) => !text.some(([start, end]) => m.index >= start && m.index < end));
}

/** What the application code says about the database: tables it reads or writes (name -> first use) and schemas it picks. */
function codeUses(ctx, files) {
  const tables = new Map();
  const schemas = new Set();
  for (const file of files) {
    if (!CODE_FILE.test(file) || isTestPath(file) || isReferenceCopy(`${file}/x`)) continue;
    const src = readText(ctx, file);
    if (src === null) continue;
    for (const m of src.matchAll(SCHEMA_CALL)) schemas.add(m[2]);
    for (const m of tableCalls(src, file)) {
      if (tables.has(m[2])) continue;
      tables.set(m[2], `${file}:${src.slice(0, m.index).split('\n').length}: ${m[0]}`);
    }
  }
  return { tables, schemas };
}

/** The schemas the API of one database serves: the two defaults, what config.toml adds and what the code asks for. */
function exposedSchemas(ctx, files, supabaseDir, code) {
  const config = `${supabaseDir}/config.toml`;
  const text = files.includes(config) ? readText(ctx, config) ?? '' : '';
  const section = /^[ \t]*\[api\][^\n]*\n((?:(?![ \t]*\[)[^\n]*\n?)*)/m.exec(text)?.[1] ?? '';
  const listed = /^[ \t]*schemas[ \t]*=[ \t]*\[([^\]]*)\]/m.exec(section)?.[1] ?? '';
  const custom = [...listed.matchAll(/["']([^"']+)["']/g)].map((m) => m[1]).concat([...code.schemas]);
  return new Set([...EXPOSED_SCHEMAS, ...custom.filter((s) => !INTERNAL_SCHEMA.test(s))]);
}

/** A connection string that points at Supabase. */
const SUPABASE_DB = /postgres(?:ql)?:\/\/[^\s'"]*(?:supabase\.(?:co|com|in)\b|(?:127\.0\.0\.1|localhost):54322)/i;
/** Packages that only talk to another company's Postgres. */
const OTHER_DRIVERS = ['@neondatabase/serverless', '@vercel/postgres'];

/** True when a connection string names a real server, not a blank to fill in (including the line `prisma init` writes). */
function namesAServer(url) {
  if (url.includes('johndoe:randompassword')) return false;
  const after = url.slice(url.indexOf('//') + 2);
  const host = after.slice(after.lastIndexOf('@') + 1).split(/[/:?]/)[0];
  return !!host && !/[<>[\]{}$]/.test(host) && !/^(?:host|hostname|db_host|your[-_].*|(?:.*\.)?example\.(?:com|org))$/i.test(host);
}

/** What the env files and packages say about which database is used: { supabase, other }. Commented lines do not count. */
function databaseNamed(ctx, files) {
  const out = { supabase: false, other: false };
  for (const file of files.filter((f) => /(^|\/)\.env[^/]*$/.test(f))) {
    for (const line of (readText(ctx, file) ?? '').split('\n')) {
      if (/^\s*#/.test(line)) continue;
      for (const [url] of line.matchAll(/postgres(?:ql)?:\/\/[^\s'"]+/gi)) {
        if (SUPABASE_DB.test(url)) out.supabase = true;
        else if (namesAServer(url)) out.other = true;
      }
    }
  }
  out.other ||= files.filter((f) => /(^|\/)package\.json$/.test(f)).some((f) => {
    try {
      const j = JSON.parse(readText(ctx, f));
      return OTHER_DRIVERS.some((name) => j?.dependencies?.[name] ?? j?.devDependencies?.[name]);
    } catch { return false; }
  });
  return out;
}

/**
 * True when the Drizzle or Prisma migrations of this project run against the Supabase database. In order: a Supabase connection
 * string; their tables used through supabase-js, given a policy by the Supabase SQL, or written for Supabase sign-in; another
 * database named; a Supabase folder with settings or SQL.
 */
function ormIsSupabase(ctx, files, project, code) {
  const named = databaseNamed(ctx, files);
  if (named.supabase) return true;
  const { orm } = project.kinds;
  const own = [...project.state.tables].filter(([, t]) => orm.includes(t.file));
  if (own.some(([key, t]) => code.tables.has(t.name) || project.state.policies.some((p) => p.table === key))) return true;
  if (orm.some((f) => /\bauth\s*\.\s*(?:uid\s*\(|users\b)/i.test(readText(ctx, f) ?? ''))) return true;
  if (named.other) return false;
  return files.includes(`${project.supabaseDir}/config.toml`) || [project.kinds.migrations, project.kinds.schema, project.kinds.schemas].some((l) => l.length > 0);
}

/** SQL files VSG does not apply that create tables: [{ file, name }]. */
function looseTables(ctx, files, applied) {
  const out = [];
  for (const file of files) {
    if (!/\.sql$/i.test(file) || applied.has(file) || isReferenceCopy(`${file}/x`) || /(^|\/)(?:supabase\/seed|seeds?\/)/i.test(file)) continue;
    const src = readText(ctx, file);
    if (src === null || !/create\s+table/i.test(src)) continue;
    const toks = tokenize(src);
    for (let i = 0; i < toks.length; i++) {
      if (toks[i].v !== 'create' || toks[i + 1]?.v !== 'table') continue;
      let j = i + 2;
      if (toks[j]?.v === 'if') j += 3;
      if (toks[j + 1]?.v === '.') { if (toks[j].v !== 'public') continue; j += 2; }
      if (toks[j]?.k === 'w' || toks[j]?.k === 'q') out.push({ file, name: toks[j].v });
    }
  }
  return out;
}

const some = (names) => names.slice(0, 10).join(', ') + (names.length > 10 ? ` and ${names.length - 10} more` : '');

/** One "could not verify" item for tables that exist (the code uses them, or other SQL creates them) but VSG has no SQL for. */
function unseenTables(ctx, files, projects, code) {
  const known = new Set();
  for (const { state } of projects) {
    for (const map of [state.tables, state.views, state.external]) for (const x of map.values()) known.add(x.name);
    for (const b of state.buckets.keys()) known.add(b);
  }
  const used = [...code.tables].filter(([name]) => !known.has(name)).sort(([a], [b]) => (a < b ? -1 : 1));
  const loose = looseTables(ctx, files, new Set(projects.flatMap((p) => p.files))).filter((t) => !known.has(t.name) && !code.tables.has(t.name))
    .sort((a, b) => (`${a.name}\n${a.file}` < `${b.name}\n${b.file}` ? -1 : 1));
  if (!used.length && !loose.length) return null;
  const rule = 'supabase-rls-unverified';
  const parts = [];
  if (used.length) parts.push(`The code reads or writes these tables, and no migration creates them: ${some(used.map(([n]) => n))}. They may have been made in the Supabase dashboard.`);
  if (loose.length) parts.push(`These tables are created in SQL files that are not migrations, so VSG did not apply them: ${some([...new Set(loose.map((t) => `${t.name} (${t.file})`))])}.`);
  const names = [...new Set([...used.map(([n]) => n), ...loose.map((t) => t.name)])].sort();
  return {
    category: 'supabase', severity: 'medium', confidence: 'low', tool: 'vsg', ruleId: rule, cwe: ['CWE-862'], unverified: true, unlock: SAVE_SCHEMA,
    subject: UNSEEN_SUBJECT, key: `${rule}:${UNSEEN_SUBJECT}`, location: {}, refs: [DOCS],
    title: 'Could not verify: VSG has no SQL for some of your tables',
    description: `VSG cannot see whether row level security (RLS, the rule that limits which rows each visitor may use) is on for these. ${parts.join(' ')}`,
    impact: 'If RLS is off for a table, anyone who has the public (anon) key can read, change and delete every row in it.',
    evidence: used[0]?.[1] ?? `${loose[0].file}: create table ${loose[0].name}`,
    fix: `In the Supabase SQL editor, run: ${CHECK_SQL} For every table where rowsecurity is false, run: ${some(names.map((n) => `alter table public.${/^[a-z_][a-z0-9_]*$/.test(n) ? n : `"${n}"`} enable row level security;`))} and add the policies the app needs. To let VSG check them, save the database definition with: supabase db pull`,
    verify: 'Confirm the query shows rowsecurity as true for every table. After saving the schema under supabase/, run VSG again and confirm this item is gone.',
  };
}

/** The one project-level "could not verify" item for a Supabase project with no SQL; null when the project does not use Supabase. */
function noSqlItem(ctx, files) {
  if (!usesSupabase(ctx, files)) return null;
  const tables = new Set();
  let first = null;
  for (const file of files) {
    if (!CODE_FILE.test(file) || isTestPath(file)) continue;
    const src = readText(ctx, file);
    if (src === null) continue;
    for (const m of tableCalls(src, file)) {
      tables.add(m[2]);
      first ??= `${file}:${src.slice(0, m.index).split('\n').length}: ${m[0]}`;
    }
  }
  const names = [...tables].sort();
  const shown = names.slice(0, 10).join(', ') + (names.length > 10 ? ` and ${names.length - 10} more` : '');
  const prisma = files.some((f) => /(^|\/)prisma\/(?:schema\.prisma$|migrations\/)/.test(f));
  const rule = 'supabase-rls-unverified';
  return {
    category: 'supabase', severity: 'medium', confidence: 'low', tool: 'vsg', ruleId: rule, cwe: ['CWE-862'], unverified: true, unlock: SAVE_SCHEMA,
    subject: PROJECT_SUBJECT, key: `${rule}:${PROJECT_SUBJECT}`, location: {}, refs: [DOCS],
    title: 'Could not verify: VSG found no migrations, so it cannot tell whether your tables are protected',
    description: `This project uses Supabase, but there is no SQL under supabase/ (migrations, schema.sql or schemas), so VSG cannot see whether row level security (RLS, the rule that limits which rows each visitor may use) is on.${names.length ? ` The code reads or writes these tables: ${shown}.` : ''}${prisma ? ' The project also uses Prisma. Tables Prisma creates in the public schema are reachable through the Supabase API unless RLS is on.' : ''}`,
    impact: 'If RLS is off for a table, anyone who has the public (anon) key can read, change and delete every row in it.',
    evidence: first ?? 'Supabase is used and no .sql file was found under supabase/',
    fix: `In the Supabase SQL editor, run: ${CHECK_SQL} For every table where rowsecurity is false, run: alter table public.your_table enable row level security; and add the policies the app needs. To let VSG check the database, save it in the project with: supabase db pull`,
    verify: 'Confirm the query shows rowsecurity as true for every table (if you have no tables, for example when you use Supabase only for sign-in, there is nothing to fix). After saving the schema under supabase/, run VSG again and confirm this item is gone.',
  };
}

// ---- run ----
export async function run(ctx) {
  const publicTables = new Set((ctx.config?.publicTables ?? []).map((s) => s.toLowerCase()));
  const files = projectFiles(ctx);
  const findings = [];
  const subjects = [];
  const evidence = { migrationDirs: [], referenceCopies: [], statements: 0, skippedStatements: 0, skipped: [], unreadFiles: [] };
  const projects = migrationStates(ctx.repo, files, ctx);
  const own = projects.filter((p) => !isReferenceCopy(p.dir));
  const supabase = projects.length > 0 && usesSupabase(ctx, files);
  const code = supabase ? codeUses(ctx, files) : { tables: new Map(), schemas: new Set() };
  const unparsedIn = new Set();
  let unparsed = 0;

  for (const project of projects) {
    const { dir, supabaseDir, files: read, kinds, state } = project;
    const orm = kinds.orm.length && !ormIsSupabase(ctx, files, project, code) ? new Set(kinds.orm) : new Set();
    const result = analyzeState(state, publicTables, { exposed: exposedSchemas(ctx, files, supabaseDir, code), orm });
    const reference = isReferenceCopy(dir);
    // two databases can hold a table of the same name, so say which one is meant
    const suffix = reference || own.length > 1 ? `@${supabaseDir}` : '';
    for (const f of result.findings) {
      f.subject += suffix;
      f.key += suffix;
      if (reference) {
        f.severity = 'medium';
        f.title = `${f.title} (reference copy)`;
        f.description = `Reference copy: this migration folder (${dir}) is outside the project's own supabase/migrations, so it is reported but does not block. The SQL is real if anyone copies it into a live project. ${f.description}`;
      }
    }
    if (reference) evidence.referenceCopies.push({ dir, findings: result.findings.length });
    findings.push(...result.findings);
    // when part of the SQL was not read, "nothing wrong" is not proven
    for (const s of result.subjects) subjects.push({ id: `${s.id}${suffix}`, file: s.file, state: state.skipped.length && s.state === 'safe' ? 'unverified' : s.state });

    evidence.migrationDirs.push({ dir, files: read.length, tables: state.tables.size, policies: state.policies.length, functions: state.functions.size, views: state.views.size, buckets: state.buckets.size, rlsEnabledByDoBlock: state.dynamicRlsApplied, ...(state.largeSeed ? { notRead: `${state.largeSeed} is sample data over 1 MiB` } : {}) });
    if (kinds.migrations.length && (kinds.schema.length || kinds.schemas.length)) {
      (evidence.order ??= []).push(`${supabaseDir}: migrations first, then schema files in name order`);
    }
    evidence.statements += state.statements;
    for (const s of reference ? [] : state.skipped) {
      if (s.unread) evidence.unreadFiles.push({ file: s.file, why: s.reason });
      else { unparsed++; unparsedIn.add(s.file); }
    }
    evidence.skippedStatements += reference ? 0 : state.skipped.filter((s) => !s.unread).length;
    evidence.skipped.push(...state.skipped.filter((s) => !s.unread).slice(0, reference ? 0 : 20));
  }
  evidence.skipped = evidence.skipped.slice(0, 20);

  // seed.sql alone, without a table in it, is not a description of the database
  const described = projects.some((p) => p.files.length > p.kinds.seed.length || p.state.tables.size > 0);
  const unseen = described ? null : noSqlItem(ctx, files);
  if (unseen) findings.push(unseen);
  const missing = described && supabase ? unseenTables(ctx, files, projects, code) : null;
  // No "safe" state for this subject, ever: a later run cannot know which tables an earlier one listed (one may only have left the
  // code), so a comparison must not call the item fixed. A table that gets SQL is judged under its own name.
  if (missing) {
    findings.push(missing);
    subjects.push({ id: UNSEEN_SUBJECT, file: null, state: 'unverified' });
  }
  const degraded = unparsed > 0 || evidence.unreadFiles.length > 0;
  if (unseen || described) subjects.push({ id: PROJECT_SUBJECT, file: null, state: unseen || missing || degraded ? 'unverified' : 'safe' });

  const advisor = await importAdvisors(ctx, evidence.migrationDirs.map((d) => d.dir));
  evidence.advisor = { status: advisor.status, reason: advisor.reason, ref: advisor.ref ?? null, count: advisor.count ?? 0, unreadable: advisor.unreadable ?? 0 };
  if (advisor.findings) findings.push(...advisor.findings);

  const notes = [];
  if (unparsed) notes.push(`${unparsed} SQL statement(s) could not be parsed and were skipped in ${[...unparsedIn].sort().join(', ')} (see evidence).`);
  if (evidence.unreadFiles.length) notes.push(`${evidence.unreadFiles.length} SQL file(s) were not read: ${evidence.unreadFiles.map((u) => `${u.file} (${u.why.replace('the file was not read: ', '')})`).join(', ')}.`);
  if (!described) notes.push('No SQL was found under supabase/, so the static analysis did not run.');
  if (advisor.status === 'failed') notes.push(advisor.reason);
  if (!described && !unseen && advisor.status !== 'imported') {
    return { status: 'not_run', reason: `${notes[0]} ${advisor.reason || ''}`.trim() };
  }
  const reason = `${degraded ? 'degraded: ' : ''}${notes.join(' ')}`;
  const raw = { 'summary.json': JSON.stringify(evidence, null, 2) }; // raw evidence is { filename: text }
  if (advisor.lints) raw['advisor-lints.json'] = JSON.stringify(advisor.lints, null, 2);
  subjects.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { status: 'ran', ...(degraded ? { degraded: true } : {}), reason, findings, subjects, evidence: raw };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run };
