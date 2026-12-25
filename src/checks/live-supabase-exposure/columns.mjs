// Column names of the tables that Prisma and Drizzle files declare, so that a refused table can be asked for column by column.
// Returns Map("schema.table" -> { columns: [name], complete }). `complete` is false when a column may be missing from the list.
import { parseSource, unwrap, walk } from '../_lib/js-ast.mjs';
import { readText } from '../_lib/source.mjs';

const SOURCE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;

function prisma(text, add) {
  const blocks = [...text.matchAll(/^[ \t]*(model|view)\s+(\w+)\s*\{([\s\S]*?)^[ \t]*\}/gm)];
  const models = new Set(blocks.map((m) => m[2]));
  for (const [, , model, body] of blocks) {
    const table = /@@map\(\s*(?:name:\s*)?"([^"]+)"/.exec(body)?.[1] ?? model;
    const schema = /@@schema\(\s*"([^"]+)"/.exec(body)?.[1] ?? 'public';
    const columns = [];
    for (const line of body.split('\n')) {
      const field = /^\s*(\w+)\s+(\w+)(?:\([^)]*\))?(?:\[\])?\??(.*)$/.exec(line.replace(/\/\/.*$/, ''));
      // a field whose type is another model is a relation, not a column
      if (!field || models.has(field[2]) || /@ignore\b|@relation\b/.test(field[3])) continue;
      columns.push(/@map\(\s*(?:name:\s*)?"([^"]+)"/.exec(field[3])?.[1] ?? field[1]);
    }
    add(`${schema}.${table}`, columns, true);
  }
}

const keyOf = (node) => (node?.type === 'Identifier' ? node.name : node?.type === 'StringLiteral' ? node.value : null);

/** The column name a builder call such as text('col').notNull() gives, or the property name when it gives none. */
function columnName(value, key) {
  let node = unwrap(value);
  while (node?.type === 'CallExpression') {
    const callee = unwrap(node.callee);
    if (callee?.type === 'MemberExpression' && unwrap(callee.object)?.type === 'CallExpression') { node = unwrap(callee.object); continue; }
    return node.arguments[0]?.type === 'StringLiteral' ? node.arguments[0].value : key;
  }
  return null;
}

function drizzle(text, file, add) {
  const parsed = parseSource(text, file);
  if (!parsed) return;
  const schemas = new Map([...text.matchAll(/\b(\w+)\s*=\s*pgSchema\(\s*['"]([^'"]+)['"]/g)].map((m) => [m[1], m[2]]));
  walk(parsed.ast, (node) => {
    if (node.type !== 'CallExpression') return;
    let callee = unwrap(node.callee);
    if (callee?.type === 'MemberExpression' && callee.property.name === 'withRLS') callee = unwrap(callee.object);
    let schema = null;
    if (callee?.type === 'Identifier' && /^(?:pg|mysql|sqlite)Table$/.test(callee.name)) schema = 'public';
    else if (callee?.type === 'MemberExpression' && callee.property.name === 'table') schema = schemas.get(callee.object.name) ?? null;
    const [first, second] = node.arguments;
    if (!schema || first?.type !== 'StringLiteral') return;
    let body = unwrap(second);
    if (body?.type === 'ArrowFunctionExpression' || body?.type === 'FunctionExpression') {
      body = body.body.type === 'BlockStatement' ? unwrap(body.body.body.find((s) => s.type === 'ReturnStatement')?.argument) : unwrap(body.body);
    }
    const columns = [];
    let complete = body?.type === 'ObjectExpression';
    for (const property of complete ? body.properties : []) {
      const key = property.type === 'ObjectProperty' ? keyOf(property.key) : null;
      const name = key === null ? null : columnName(property.value, key);
      if (name === null) complete = false; // a spread or a column built elsewhere
      else columns.push(name);
    }
    add(`${schema}.${first.value}`, columns, complete);
  });
}

export function ormColumns(ctx, files) {
  const out = new Map();
  const add = (table, columns, complete) => {
    const known = out.get(table) ?? { columns: [], complete: false };
    out.set(table, { columns: [...new Set([...known.columns, ...columns])], complete: known.complete || complete });
  };
  for (const file of files) {
    if (file.endsWith('.prisma')) prisma(readText(ctx, file) ?? '', add);
    else if (SOURCE.test(file)) {
      const text = readText(ctx, file) ?? '';
      if (/['"]drizzle-orm/.test(text)) drizzle(text, file, add);
    }
  }
  return out;
}
