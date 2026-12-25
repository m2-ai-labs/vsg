// table, bucket and database function items: the state after applying supabase/migrations in order (the reader the supabase-static
// check uses), plus what only schema files, config.toml or the code name (data.mjs).
import { readText } from '../checks/_lib/source.mjs';
import { isReferenceCopy, migrationStates, rlsStatus } from '../checks/supabase-static/index.mjs';
import { byCodePoint, item } from './common.mjs';
import { otherBuckets, otherTables } from './data.mjs';

/** public and graphql_public, plus whatever [api] schemas in supabase/config.toml adds. */
function exposedSchemas(ctx, configFile, known) {
  const schemas = new Set(['public', 'graphql_public']);
  const text = known.has(configFile) ? readText(ctx, configFile) ?? '' : '';
  const section = /^[ \t]*\[api\][^\n]*\n((?:(?![ \t]*\[)[^\n]*\n?)*)/m.exec(text)?.[1] ?? '';
  const list = /^[ \t]*schemas[ \t]*=[ \t]*\[([^\]]*)\]/m.exec(section)?.[1] ?? '';
  for (const m of list.matchAll(/["']([^"']+)["']/g)) schemas.add(m[1]);
  return schemas;
}

const API_ROLES = ['public', 'anon', 'authenticated'];

/** A trigger function is run by the database itself and cannot be called through the API. */
function isTriggerFunction(ctx, fn) {
  const head = (readText(ctx, fn.file) ?? '').split('\n').slice(fn.line - 1).join('\n').slice(0, 4000);
  return /\breturns\s+(?:event_)?trigger\b/i.test(head.split(/\$[\w]*\$/)[0]);
}

export function databaseItems(ctx, files, skip) {
  const out = [];
  const known = new Set(files);
  for (const { dir, state } of migrationStates(ctx.repo, files.filter((f) => !skip(f)))) {
    if (isReferenceCopy(dir)) continue; // a copy kept for reading, not this project's schema
    const supabaseDir = dir.slice(0, dir.lastIndexOf('/'));
    const folder = supabaseDir.split('/').slice(0, -1).join('/');
    const at = folder ? ` @${folder}` : '';
    const exposed = exposedSchemas(ctx, `${supabaseDir}/config.toml`, known);
    for (const [key, table] of state.tables) {
      if (!exposed.has(table.schema)) continue;
      const policies = state.policies.filter((p) => p.table === key).map((p) => p.name).sort(byCodePoint);
      out.push(item('table', `${key}${at}`, { file: table.file, line: table.line, areas: ['supabase'], detail: { rls: rlsStatus(table, state), policies } }));
    }
    for (const bucket of state.buckets.values()) {
      out.push(item('bucket', `${bucket.id}${at}`, { file: bucket.file, line: bucket.line, areas: ['supabase'], detail: { public: bucket.public } }));
    }
    // A view can show rows that the table's own rules would hide, so each one the API can reach is listed.
    for (const [key, view] of state.views) {
      if (!exposed.has(view.schema) || !(view.privs.anon.size || view.privs.authenticated.size)) continue;
      out.push(item('table', `${key}${at}`, { file: view.file, line: view.line, areas: ['supabase'], detail: { view: true, materialized: view.materialized, securityInvoker: view.invoker, policies: [] } }));
    }
    const storage = state.policies.filter((p) => p.table === 'storage.objects').sort((a, b) => byCodePoint(a.file, b.file) || a.line - b.line);
    if (storage.length) {
      out.push(item('table', `storage.objects${at}`, { file: storage[0].file, line: storage[0].line, areas: ['supabase'], detail: { rls: 'enabled', policies: storage.map((p) => p.name).sort(byCodePoint) } }));
    }
  }
  return out;
}

/** Database functions the API exposes as POST /rest/v1/rpc/<name>: one route item per name. */
export function rpcRoutes(ctx, files, skip) {
  const out = [];
  const known = new Set(files);
  for (const { dir, state } of migrationStates(ctx.repo, files.filter((f) => !skip(f)))) {
    if (isReferenceCopy(dir)) continue;
    const supabaseDir = dir.slice(0, dir.lastIndexOf('/'));
    const folder = supabaseDir.split('/').slice(0, -1).join('/');
    const exposed = exposedSchemas(ctx, `${supabaseDir}/config.toml`, known);
    const listed = new Set();
    for (const fn of state.functions.values()) {
      const name = fn.schema === 'public' ? fn.name : `${fn.schema}.${fn.name}`;
      if (!exposed.has(fn.schema) || listed.has(name) || !API_ROLES.some((r) => fn.exec.has(r)) || isTriggerFunction(ctx, fn)) continue;
      listed.add(name);
      out.push({ method: 'POST', url: `/rest/v1/rpc/${name}`, folder, file: fn.file, line: fn.line, areas: ['access-control', 'supabase'], detail: { rpc: true, securityDefiner: fn.definer } });
    }
  }
  return out;
}

/** Tables and buckets that no Supabase SQL creates. Kept apart so each name is checked against what the SQL already listed. */
export function extraDataItems(ctx, files, skip, listed) {
  const tables = new Set();
  const buckets = new Set();
  for (const i of listed) (i.kind === 'bucket' ? buckets : tables).add(i.kind === 'bucket' ? i.name : i.name.split(' @')[0]);
  for (const { state } of migrationStates(ctx.repo, files.filter((f) => !skip(f)))) {
    for (const key of [...state.tables.keys(), ...state.views.keys()]) tables.add(key);
  }
  return [...otherTables(ctx, files, skip, tables), ...otherBuckets(ctx, files, skip, buckets)];
}
