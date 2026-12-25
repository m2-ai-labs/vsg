// Tables and buckets that no Supabase SQL describes: Prisma and Drizzle schema files, names the code reads with .from('...'), and
// buckets declared in supabase/config.toml or created from code.
import { parseSource, unwrap, walk, dottedName } from '../checks/_lib/js-ast.mjs';
import { readText } from '../checks/_lib/source.mjs';
import { isReferenceCopy } from '../checks/supabase-static/index.mjs';
import { byCodePoint, isTestFile, item } from './common.mjs';

const SOURCE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
const lineAt = (text, index) => text.slice(0, index).split('\n').length;

/** "schema.name" (lower case) -> { file, line } for CREATE TABLE statements in SQL migrations outside supabase folders. */
function otherSql(ctx, files, skip) {
  const out = new Map();
  for (const file of files) {
    if (!/(?:^|\/)(?:prisma\/migrations|drizzle|migrations)\/(?:.*\/)?[^/]+\.sql$/i.test(file) || /(?:^|\/)supabase\//.test(file) || isTestFile(file) || skip(file)) continue;
    const text = readText(ctx, file) ?? '';
    for (const m of text.matchAll(/\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?(?:["`]?([\w$]+)["`]?\.)?["`]?([\w$]+)["`]?/gi)) {
      const key = `${m[1] ?? 'public'}.${m[2]}`.toLowerCase();
      if (!out.has(key)) out.set(key, { file, line: lineAt(text, m.index) });
    }
  }
  return out;
}

function prismaTables(text) {
  const out = [];
  for (const m of text.matchAll(/^[ \t]*model\s+(\w+)\s*\{([\s\S]*?)^[ \t]*\}/gm)) {
    const map = /@@map\(\s*(?:name:\s*)?"([^"]+)"/.exec(m[2])?.[1];
    const schema = /@@schema\(\s*"([^"]+)"/.exec(m[2])?.[1] ?? 'public';
    if (!/@@ignore\b/.test(m[2])) out.push({ schema, name: map ?? m[1], line: lineAt(text, m.index) });
  }
  return out;
}

function drizzleTables(text) {
  const out = [];
  const schemas = new Map([...text.matchAll(/\b(\w+)\s*=\s*(?:pg|mysql)Schema\(\s*['"]([^'"]+)['"]/g)].map((m) => [m[1], m[2]]));
  for (const m of text.matchAll(/(?:\b(?:pgTable|mysqlTable|sqliteTable)(?:\.withRLS)?|\b(\w+)\.table)\s*\(\s*['"]([^'"\n]+)['"]/g)) {
    if (m[1] && !schemas.has(m[1])) continue;
    out.push({ schema: m[1] ? schemas.get(m[1]) : 'public', name: m[2], line: lineAt(text, m.index) });
  }
  return out;
}

/** Objects whose .from() is not a table: Buffer.from, Array.from, storage.from (a file bucket) and the like. */
const NOT_A_TABLE = /(?:^|\.)(?:Buffer|Array|\w*Array|Object|Readable|DateTime|Temporal\.\w+|storage)$/;

/** [{ schema, name, line }] for supabase.from('name') and supabase.schema('s').from('name'). */
function fromCalls(text, file) {
  const parsed = parseSource(text, file);
  if (!parsed) return [];
  const out = [];
  walk(parsed.ast, (node) => {
    if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return;
    const callee = unwrap(node.callee);
    const arg = node.arguments[0];
    if (!/MemberExpression$/.test(callee?.type) || callee.property.name !== 'from' || node.arguments.length !== 1) return;
    const name = arg?.type === 'StringLiteral' ? arg.value : arg?.type === 'TemplateLiteral' && !arg.expressions.length ? arg.quasis[0].value.cooked : null;
    if (!name || NOT_A_TABLE.test(dottedName(callee.object) ?? '')) return;
    const via = unwrap(callee.object);
    const schema = via?.type === 'CallExpression' && via.callee?.property?.name === 'schema' && via.arguments[0]?.type === 'StringLiteral' ? via.arguments[0].value : 'public';
    out.push({ schema, name, line: node.loc?.start?.line ?? 1 });
  });
  return out;
}

/** `seen` holds every "schema.name" the Supabase SQL already knows. */
export function otherTables(ctx, files, skip, seen) {
  const found = new Map(); // "schema.name" -> { source, file, line }
  const add = (source, file, { schema, name, line }) => {
    const key = `${schema}.${name}`;
    if (!seen.has(key) && !found.has(key)) found.set(key, { source, file, line });
  };
  const usable = [...files].sort(byCodePoint).filter((f) => !isTestFile(f) && !skip(f));
  for (const file of usable.filter((f) => f.endsWith('.prisma'))) {
    for (const t of prismaTables(readText(ctx, file) ?? '')) add('prisma', file, t);
  }
  const code = usable.filter((f) => SOURCE.test(f) && !/\.min\.[cm]?js$/i.test(f)).map((file) => [file, readText(ctx, file) ?? '']);
  for (const [file, text] of code) {
    if (/['"]drizzle-orm/.test(text)) for (const t of drizzleTables(text)) add('drizzle', file, t);
  }
  if (ctx.detection?.supabase) {
    for (const [file, text] of code) {
      if (/supabase/i.test(text) && text.includes('.from(')) for (const t of fromCalls(text, file)) add('code', file, t);
    }
  }
  const sql = otherSql(ctx, files, skip);
  return [...found].map(([key, at]) => {
    // Where SQL creates the table, the item points there: that is what a review can cite for it.
    const made = sql.get(key.toLowerCase());
    return item('table', key, {
      file: made?.file ?? at.file, line: made?.line ?? at.line, areas: [ctx.detection?.supabase ? 'supabase' : 'access-control'],
      detail: { rls: 'unknown', policies: [], source: at.source, ...(made && at.source !== 'code' ? { schemaFile: at.file } : {}) },
    });
  });
}

/** `seen` holds the bucket ids the SQL already created. */
export function otherBuckets(ctx, files, skip, seen) {
  const found = new Map();
  const add = (id, file, line, isPublic, source, folder = '') => {
    const name = folder ? `${id} @${folder}` : id;
    if (!seen.has(name) && !found.has(name)) found.set(name, item('bucket', name, { file, line, areas: ['supabase'], detail: { public: isPublic, source } }));
  };
  // config.toml is read first: it states whether a bucket is public, so it wins over a call that names the same one
  const configFirst = [...files].sort((a, b) => Number(b.endsWith('.toml')) - Number(a.endsWith('.toml')) || byCodePoint(a, b));
  for (const file of configFirst) {
    if (isTestFile(file) || skip(file)) continue;
    const config = /^((?:.*\/)?)supabase\/config\.toml$/.exec(file);
    if (config) {
      if (isReferenceCopy(`${config[1]}supabase/migrations`)) continue;
      const text = readText(ctx, file) ?? '';
      for (const m of text.matchAll(/^[ \t]*\[storage\.buckets\.["']?([^\]"'\n]+)["']?\][^\n]*\n((?:(?![ \t]*\[)[^\n]*\n?)*)/gm)) {
        add(m[1], file, lineAt(text, m.index), /^[ \t]*public[ \t]*=[ \t]*true/m.test(m[2]), 'config', config[1].replace(/\/$/, ''));
      }
    } else if (SOURCE.test(file)) {
      const text = readText(ctx, file) ?? '';
      if (!text.includes('createBucket')) continue;
      for (const m of text.matchAll(/\.createBucket\s*\(\s*(?:(['"`])([^'"`$\n]+)\1\s*(?:,\s*\{([^}]*)\})?)?/g)) {
        const flag = /\bpublic\s*:\s*(true|false)\b/.exec(m[3] ?? '')?.[1];
        add(m[2] ?? `(named while running, in ${file})`, file, lineAt(text, m.index), flag ? flag === 'true' : null, 'code');
      }
    }
  }
  return [...found.values()];
}
