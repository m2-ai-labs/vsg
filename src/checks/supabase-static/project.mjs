// Finds the SQL of each database (Supabase folders, plus Drizzle and Prisma migrations of a Supabase project) and replays it in
// order, reading through the shared size limits.
import fs from 'node:fs';
import path from 'node:path';
import { MAX_FILE_BYTES, readText, skippedReads } from '../_lib/source.mjs';
import { applyMigration, finishState } from './state.mjs';
import { newState } from './statements.mjs';

const SQL_FILE = /^((?:.*\/)?supabase)\/(?:(migrations)\/.+|(schema)|(schemas)\/.+|(seed))\.sql$/i;
/** Folders that are clearly samples. apps/docs and packages/docs are real apps that happen to be called docs. */
const SAMPLE_SEGMENT = /^(?:docs|examples|fixtures|test|tests|node_modules|reference|templates|.+-reference)$/i;
export const isReferenceCopy = (dir) => {
  const parts = dir.split('/').slice(0, -2);
  return parts.some((seg, i) => SAMPLE_SEGMENT.test(seg) && !(/^docs$/i.test(seg) && /^(?:apps|packages)$/i.test(parts[i - 1] ?? '')));
};

const byName = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** True when the project uses Supabase: a supabase folder with settings or migrations, or a Supabase package. */
export function usesSupabase(ctx, files) {
  if (files.some((f) => /(^|\/)supabase\/(?:config\.toml$|migrations\/)/.test(f))) return true;
  return files.filter((f) => /(^|\/)package\.json$/.test(f)).some((f) => {
    try {
      const j = JSON.parse(readText(ctx, f));
      return ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'].some((k) => Object.keys(j?.[k] ?? {}).some((n) => n.startsWith('@supabase/') || n === 'supabase'));
    } catch { return false; }
  });
}

const DRIZZLE_CONFIG = /^((?:.*\/)?)drizzle\.config\.(?:ts|js|mjs|cjs|json)$/;
const PRISMA_MIGRATION = /^((?:.*\/)?)prisma\/migrations\/[^/]+\/migration\.sql$/;
const DRIZZLE_FOLDER = /^((?:.*\/)?)drizzle\/.+\.sql$/;

/** Migration files of Drizzle and Prisma for a Postgres database: Map of project folder -> files. */
function ormMigrations(files, ctx) {
  const outputs = []; // { root, prefix, postgres }
  for (const file of files) {
    const m = DRIZZLE_CONFIG.exec(file);
    if (!m) continue;
    const src = readText(ctx, file) ?? '';
    const out = /\bout['"]?\s*:\s*['"](?:\.\/)?([^'"]+?)\/?['"]/.exec(src)?.[1] ?? 'drizzle';
    outputs.push({ root: m[1], prefix: `${m[1]}${out}/`, postgres: !/\bdialect['"]?\s*:\s*['"](?:sqlite|mysql|turso|singlestore)['"]/.test(src) });
  }
  const groups = new Map();
  const add = (root, file) => { if (!groups.has(root)) groups.set(root, []); groups.get(root).push(file); };
  for (const file of files) {
    if (!file.endsWith('.sql') || /(^|\/)supabase\//.test(file) || isReferenceCopy(`${file}/x`)) continue;
    const prisma = PRISMA_MIGRATION.exec(file);
    if (prisma) {
      const lock = `${prisma[1]}prisma/migrations/migration_lock.toml`;
      if (!files.includes(lock) || /provider\s*=\s*"postgres(?:ql)?"/.test(readText(ctx, lock) ?? '')) add(prisma[1], file);
      continue;
    }
    const configured = outputs.find((o) => file.startsWith(o.prefix));
    const root = configured?.root ?? DRIZZLE_FOLDER.exec(file)?.[1];
    if (root === undefined || configured?.postgres === false || outputs.some((o) => !o.postgres && o.root === root)) continue;
    // backquoted names are MySQL or SQLite, not Postgres
    if (!/(?:TABLE|table)\s+`/.test(readText(ctx, file) ?? '')) add(root, file);
  }
  return groups;
}

/** The Supabase folder that the migrations of one project folder belong to. */
function folderFor(root, dirs) {
  const own = dirs.filter((d) => !isReferenceCopy(`${d}/migrations`));
  const above = own.filter((d) => root.startsWith(d.slice(0, -'supabase'.length))).sort((a, b) => b.length - a.length);
  return above[0] ?? (own.length === 1 ? own[0] : `${root}supabase`);
}

const tooLarge = (repo, file) => {
  try { return fs.lstatSync(path.join(repo, file)).size > MAX_FILE_BYTES; } catch { return false; }
};

/**
 * Applies every Supabase folder among `files`: migrations in file-name order, then schema.sql, then schemas/ in name order, then
 * the table definitions of seed.sql. Returns [{ dir, supabaseDir, files, kinds, state }] sorted by dir, where dir is
 * "<supabaseDir>/migrations" whether or not that folder holds files.
 */
export function migrationStates(repo, files, ctx = { repo }) {
  const byDir = new Map();
  const kindsOf = (dir) => {
    if (!byDir.has(dir)) byDir.set(dir, { orm: [], migrations: [], schema: [], schemas: [], seed: [] });
    return byDir.get(dir);
  };
  for (const file of files) {
    const m = SQL_FILE.exec(file);
    if (!m) continue;
    const [, supabaseDir, migration, schema, schemas] = m;
    kindsOf(supabaseDir)[migration ? 'migrations' : schema ? 'schema' : schemas ? 'schemas' : 'seed'].push(file);
  }
  if (usesSupabase(ctx, files)) {
    const dirs = [...byDir.keys()].sort(byName);
    for (const [root, list] of [...ormMigrations(files, ctx)].sort(([a], [b]) => byName(a, b))) kindsOf(folderFor(root, dirs)).orm.push(...list);
  }
  return [...byDir].sort(([a], [b]) => byName(a, b)).map(([supabaseDir, kinds]) => {
    for (const list of Object.values(kinds)) list.sort(byName); // file-name order is the order Supabase applies migrations
    // Drizzle and Prisma create the tables; the Supabase SQL (usually the policies) comes after
    const ordered = [...kinds.orm, ...kinds.migrations, ...kinds.schema, ...kinds.schemas, ...kinds.seed];
    const state = newState();
    for (const file of ordered) {
      // seed.sql is sample data for a local database. A large one is not read, and that leaves nothing unproven.
      if (kinds.seed.includes(file) && tooLarge(repo, file)) { state.largeSeed = file; continue; }
      let src = readText(ctx, file);
      if (src === null) {
        const why = skippedReads(ctx).findLast((s) => s.file === file)?.why ?? 'unreadable';
        state.skipped.push({ file, line: 0, reason: `the file was not read: ${why}`, text: '', unread: true });
        continue;
      }
      if (src.charCodeAt(0) === 0xfeff) src = src.slice(1);
      const declarative = kinds.migrations.length + kinds.orm.length > 0 && (kinds.schema.includes(file) || kinds.schemas.includes(file));
      applyMigration(state, file, src, { declarative, ddlOnly: kinds.seed.includes(file) });
    }
    finishState(state);
    return { dir: `${supabaseDir}/migrations`, supabaseDir, files: ordered, kinds, state };
  });
}

/**
 * 'enabled', 'disabled', or 'unknown' when SQL that VSG cannot follow (built at run time, conditional or in a function) may change it.
 */
export function rlsStatus(table) {
  if (table.unsure?.length) return 'unknown';
  return table.rls ? 'enabled' : 'disabled';
}
