// Where the app itself writes a database field that people type into. unsafe-html blocks stored text only when it can see such a write:
// a value that is not a constant and was not cleaned, saved under the same field name. Reads syntax trees and text; runs nothing.
import { dottedName, isFunction, lineOf, unwrap, walk } from '../_lib/js-ast.mjs';
import { keyName } from '../_lib/resolve.mjs';
import { isCallNode, isMember, propOf, rootOf, SAFE } from './values.mjs';

const WRITES = /^(?:insert|insertOne|insertMany|update|updateOne|updateMany|upsert|create|createMany|add|addDoc|setDoc|updateDoc|set|values)$/;
const DATABASE = /^(?:prisma|db|database|pool|sql|knex|supabase|firestore|mongo|collection|conn|connection|client)$/i;
const DATABASE_PACKAGE = /^(?:@prisma\/client|pg|mysql2?|mongodb|mongoose|drizzle-orm|@supabase\/|firebase|firebase-admin|@planetscale\/|@neondatabase\/|@vercel\/postgres|knex|better-sqlite3|sqlite3|@libsql\/|kysely|sequelize|typeorm)/;
const SQL_WRITE = /\binsert\s+into\s+[\w."`]+\s*\(([^)]*)\)|\bupdate\s+[\w."`]+\s+set\s+([\s\S]*?)(?=\bwhere\b|$)/i;
const WORTH = /insert|update|upsert|create|addDoc|setDoc|\.add\(|\.set\(|\.values\(/i;

/**
 * Field name (lower case) -> the first place that writes it with a value from outside, for the names in `wanted` only: following every
 * value of every write a project makes costs far more than following the few that a sink reads.
 */
export function findWriters(tracer, project, files, wanted) {
  const found = new Map();
  for (const file of files) {
    if (found.size === wanted.size) break;
    const text = project.text(file);
    if (text === null || !WORTH.test(text)) continue;
    const mod = tracer.load(file);
    if (!mod) continue;
    /** A value that is neither written in the code nor cleaned on the way in. */
    const outside = (expr, chain) => {
      const before = tracer.gaveUp.count;
      const v = tracer.evaluate(expr, chain, mod, tracer.state());
      // a value VSG gave up on is not evidence that the app saves what somebody else chose
      if (tracer.gaveUp.count > before) return false;
      return v !== SAFE && !!(v.url || v.stored || v.model || v.unknown || v.request || v.bag || v.props || v.record || v.msgEvent);
    };
    const asked = (field) => wanted.has(field.toLowerCase()) && !found.has(field.toLowerCase());
    const note = (field, node) => { if (asked(field)) found.set(field.toLowerCase(), `${file}:${lineOf(node)}`); };
    const fields = (node, chain, depth) => {
      const n = unwrap(node);
      if (!n || depth > 4) return;
      if (n.type === 'ArrayExpression') for (const e of n.elements) fields(e, chain, depth + 1);
      if (n.type !== 'ObjectExpression') return;
      for (const p of n.properties) {
        if (p.type !== 'ObjectProperty') continue;
        const inner = unwrap(p.value);
        if (inner?.type === 'ObjectExpression') fields(inner, chain, depth + 1);
        else if (keyName(p.key) !== null && asked(keyName(p.key)) && outside(p.value, [...chain, p])) note(keyName(p.key), p);
      }
    };
    const sql = (statement, values, node, chain) => {
      const hit = SQL_WRITE.exec(statement);
      if (!hit || !values.length) return;
      const columns = (hit[1] ?? hit[2]).split(',').map((part) => /^\s*["`]?([A-Za-z_]\w*)/.exec(part)?.[1]).filter((column) => column && asked(column));
      if (columns.length && values.some((v) => outside(v, chain))) for (const column of columns) note(column, node);
    };
    walk(mod.program, (node, ancestors) => {
      const chain = [...ancestors, node];
      if (node.type === 'TaggedTemplateExpression') sql(node.quasi.quasis.map((q) => q.value.raw).join('?'), node.quasi.expressions, node, chain);
      if (!isCallNode(node) || isFunction(node)) return true;
      const callee = unwrap(node.callee);
      const first = node.arguments[0];
      const statement = first?.type === 'StringLiteral' ? first.value : first?.type === 'TemplateLiteral' ? first.quasis.map((q) => q.value.raw).join('?') : null;
      if (statement !== null) {
        const given = unwrap(node.arguments[1]);
        sql(statement, first.type === 'TemplateLiteral' ? first.expressions : given?.type === 'ArrayExpression' ? given.elements.filter(Boolean) : given ? [given] : [], node, chain);
      }
      const method = isMember(callee) ? propOf(callee) : callee.name;
      if (!WRITES.test(method ?? '')) return true;
      const root = rootOf(callee)?.name ?? '';
      const source = mod.imports.get(root)?.source ?? tracer.origin(callee, chain, mod)?.pkg ?? '';
      const chained = /(?:\.from\(\)|\.collection\(\)|\.doc\(\)|\.insert\(\)|\.update\(\))\./.test(dottedName(callee) ?? '');
      if (DATABASE.test(root) || DATABASE_PACKAGE.test(source) || chained || (/^[A-Z]/.test(root) && /^(?:create|insertMany|updateOne|updateMany)$/.test(method))) {
        for (const arg of node.arguments) fields(arg, chain, 0);
      }
      return true;
    });
  }
  return found;
}
