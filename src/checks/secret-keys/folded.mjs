// A key written as pieces that the program puts together: template literals, [..].join(), .concat() and "+" over constants declared
// in the same file. Only values that are fully written in this one file are put together. A piece that comes from another file, from
// the environment or from a function call is not guessed at, and nothing is run.
import { lineOf, parseSource, unwrap, walk } from '../_lib/js-ast.mjs';

const JS = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
// nothing to put together, or no run of key characters long enough to be a piece of one
const WORTH_PARSING = [/\$\{|\+|\.join\(|\.concat\(/, /[A-Za-z0-9_-]{16}/];
const MAX_VALUE = 2000;
const MAX_DEPTH = 60;

const nameOfCall = (node) => (node.callee?.type === 'MemberExpression' && !node.callee.computed ? node.callee.property.name : null);
const joinsStrings = (node) => (node.type === 'TemplateLiteral' && node.expressions.length > 0)
  || (node.type === 'BinaryExpression' && node.operator === '+')
  || (node.type === 'CallExpression' && /^(?:join|concat)$/.test(nameOfCall(node) ?? ''));

/** name -> initial value, for names that are declared exactly once in the file, as a const. */
function constantsOf(ast) {
  const seen = new Map();
  const declare = (name, value) => seen.set(name, seen.has(name) ? null : value);
  const names = (pattern) => walk(pattern, (n) => { if (n.type === 'Identifier') declare(n.name, null); });
  walk(ast, (n, ancestors) => {
    if (n.type === 'VariableDeclarator') {
      if (n.id.type === 'Identifier') declare(n.id.name, ancestors.at(-1)?.kind === 'const' ? n.init : null);
      else names(n.id);
    } else if (/^Import(?:Default|Namespace)?Specifier$/.test(n.type)) declare(n.local.name, null);
    else if (n.params) n.params.forEach(names);
    return true;
  });
  return seen;
}

/** The string an expression stands for, or null. */
function fold(node, constants, depth = 0, busy = new Set()) {
  const n = unwrap(node);
  if (!n || depth > MAX_DEPTH) return null;
  const again = (x) => fold(x, constants, depth + 1, busy);
  const all = (list, between = '') => {
    const parts = [];
    let length = 0;
    for (const item of list) {
      const part = item === null ? null : again(item);
      if (part === null) return null;
      length += part.length + between.length;
      if (length > MAX_VALUE) return null;
      parts.push(part);
    }
    return parts.join(between);
  };
  if (n.type === 'StringLiteral') return n.value;
  if (n.type === 'TemplateLiteral') {
    const values = n.expressions.map(again);
    if (values.includes(null)) return null;
    const out = n.quasis.map((q, i) => `${q.value.cooked ?? ''}${values[i] ?? ''}`).join('');
    return out.length > MAX_VALUE ? null : out;
  }
  if (n.type === 'BinaryExpression' && n.operator === '+') return all([n.left, n.right]);
  if (n.type === 'Identifier') {
    const value = constants.get(n.name);
    if (!value || busy.has(n.name)) return null;
    busy.add(n.name);
    const out = again(value);
    busy.delete(n.name);
    return out;
  }
  if (n.type === 'CallExpression' && nameOfCall(n) === 'concat') return all([n.callee.object, ...n.arguments]);
  if (n.type === 'CallExpression' && nameOfCall(n) === 'join') {
    let array = unwrap(n.callee.object);
    if (array?.type === 'Identifier') array = unwrap(constants.get(array.name));
    const between = n.arguments.length ? again(n.arguments[0]) : ',';
    return array?.type === 'ArrayExpression' && between !== null ? all(array.elements, between) : null;
  }
  return null;
}

/** [{ value, index, line }] for every outermost expression of a source file that puts a constant string together. */
export function foldedStrings(text, file) {
  if (!JS.test(file) || !WORTH_PARSING.every((re) => re.test(text))) return [];
  const parsed = parseSource(text, file);
  if (!parsed) return [];
  const constants = constantsOf(parsed.ast);
  const out = [];
  walk(parsed.ast, (node) => {
    if (!joinsStrings(node)) return true;
    const value = fold(node, constants);
    if (value === null) return true;
    out.push({ value, index: node.start, line: lineOf(node) ?? 1 });
    return false;
  });
  return out;
}
