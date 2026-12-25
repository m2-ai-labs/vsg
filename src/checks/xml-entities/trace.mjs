// Where a value in one file comes from: a constant (or a file of the project), a file VSG cannot vouch for, somewhere VSG cannot
// tell, or the request. Reads syntax trees only.
import { dottedName, isFunction, unwrap, walk } from '../_lib/js-ast.mjs';
import { patternNames as patternNamesOf } from '../stripe-webhook/project.mjs';

export const CONST = 'const';
export const FILE = 'file';
export const REQUEST = 'request';
export const UNKNOWN = 'unknown';
const RANK = { const: 0, file: 1, unknown: 2, request: 3 };
export const worst = (list) => list.reduce((a, b) => (RANK[b] > RANK[a] ? b : a), CONST);

export const isCall = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression';
export const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';

// Methods that put their arguments into the object they are called on.
const MUTATORS = new Set(['push', 'unshift', 'splice', 'set', 'add', 'append', 'fill', 'write', 'put', 'enqueue', 'setItem', 'insert']);
// Methods that only make something new out of a constant; anything else may bring data from outside.
const PURE_METHODS = new Set(['replace', 'replaceAll', 'trim', 'trimStart', 'trimEnd', 'join', 'concat', 'toString', 'slice', 'substring', 'substr', 'split',
  'toUpperCase', 'toLowerCase', 'map', 'filter', 'find', 'flatMap', 'reduce', 'get', 'at', 'padStart', 'padEnd', 'repeat', 'values', 'keys', 'entries', 'from',
  'stringify', 'freeze', 'normalize', 'charAt']);

const rootOf = (node) => {
  let n = unwrap(node);
  while (isMember(n)) n = unwrap(n.object);
  return n?.type === 'Identifier' ? n.name : null;
};

/**
 * Declarations of every function scope of one program: scope node -> Map(name -> { param, loop, values, props, changes }).
 * changes are the values put into the object after it was made: [{ value, chain, merge }].
 */
export function scopesOf(program, useServer) {
  const scopes = new Map([[program, new Map()]]);
  const chainOf = (ancestors) => [program, ...ancestors.filter(isFunction)];
  const entry = (scope, name) => {
    if (!scopes.has(scope)) scopes.set(scope, new Map());
    if (!scopes.get(scope).has(name)) scopes.get(scope).set(name, { param: null, loop: false, values: [], props: [], changes: [] });
    return scopes.get(scope).get(name);
  };
  const owner = (chain, name) => {
    for (let i = chain.length - 1; i >= 0; i -= 1) if (scopes.get(chain[i])?.has(name)) return chain[i];
    return chain.at(-1);
  };
  const later = [];
  walk(program, (node, ancestors) => {
    const chain = chainOf(ancestors);
    if (isFunction(node)) {
      const serverAction = useServer || node.body?.directives?.some((d) => d.value?.value === 'use server');
      node.params.forEach((param, i) => {
        const target = param.type === 'AssignmentPattern' ? param.left : param;
        const type = target.typeAnnotation?.typeAnnotation?.typeName?.name ?? '';
        const request = serverAction || (i === 0 && /^_?(?:req|request)$/.test(target.name ?? '')) || /^(?:Next)?(?:Api)?Request$/.test(type) || target.name === 'formData';
        for (const name of patternNamesOf(param)) entry(node, name).param = request ? REQUEST : UNKNOWN;
      });
    } else if (node.type === 'VariableDeclarator') {
      for (const name of patternNamesOf(node.id)) {
        const e = entry(chain.at(-1), name);
        const loop = ancestors.at(-2);
        if (node.init) e.values.push(node.init);
        else if (loop && (loop.type === 'ForOfStatement' || loop.type === 'ForInStatement') && loop.left === ancestors.at(-1)) { e.values.push(loop.right); e.loop = true; }
      }
    } else if (node.type === 'AssignmentExpression' || isCall(node)) later.push([node, chain]);
    return true;
  });
  const change = (chain, name, value, merge = false) => { if (name) entry(owner(chain, name), name).changes.push({ value, chain, merge }); };
  for (const [node, chain] of later) {
    if (node.type === 'AssignmentExpression') {
      const left = unwrap(node.left);
      if (left.type === 'Identifier') entry(owner(chain, left.name), left.name).values.push(node.right);
      else if (isMember(left)) {
        const name = rootOf(left);
        if (!name) continue;
        if (left.object.type === 'Identifier') entry(owner(chain, name), name).props.push({ key: left.computed ? null : left.property.name, value: node.right });
        change(chain, name, node.right);
      }
      continue;
    }
    const callee = unwrap(node.callee);
    if (dottedName(callee) === 'Object.assign') {
      const [target, ...sources] = node.arguments;
      for (const source of sources) change(chain, rootOf(target), source.argument ?? source, true);
    } else if (isMember(callee) && MUTATORS.has(callee.property.name)) {
      for (const a of node.arguments) change(chain, rootOf(callee.object), a.argument ?? a);
    }
  }
  return { scopes };
}

/** The entry that declares a name, seen from a scope chain, or null. */
export function lookup(scopes, chain, name) {
  for (let i = chain.length - 1; i >= 0; i -= 1) {
    const hit = scopes.get(chain[i])?.get(name);
    if (hit) return { entry: hit, chain: chain.slice(0, i + 1) };
  }
  return null;
}

/** `a.b` for a name or a plain member chain, else null. */
export const textOf = (node) => {
  const n = unwrap(node);
  if (n?.type === 'Identifier') return n.name;
  if (n?.type === 'ThisExpression') return 'this';
  if (!isMember(n) || (n.computed && n.property.type !== 'StringLiteral')) return null;
  const object = textOf(n.object);
  return object ? `${object}.${n.property.value ?? n.property.name}` : null;
};

/** The text being tested when a node is `FIXED.includes(x)`, `FIXED.has(x)` or Object.hasOwn(FIXED, x), else null. */
function listTest(node, chain, context) {
  const n = unwrap(node);
  if (!isCall(n)) return null;
  const callee = unwrap(n.callee);
  const fixedList = (list, depth = 0) => {
    const l = unwrap(list);
    if (!l || depth > 3) return false;
    if (l.type === 'ArrayExpression') return l.elements.every((e) => /^(?:String|Numeric|Boolean)Literal$/.test(e?.type ?? ''));
    if (l.type === 'ObjectExpression') return l.properties.every((p) => p.type === 'ObjectProperty' && !p.computed);
    if (l.type === 'NewExpression') return l.callee.name === 'Set' && fixedList(l.arguments[0], depth + 1);
    if (l.type !== 'Identifier') return false;
    const found = lookup(context.scopes, chain, l.name);
    return Boolean(found && !found.entry.param && !found.entry.changes.length && found.entry.values.length === 1 && fixedList(found.entry.values[0], depth + 1));
  };
  if (dottedName(callee) === 'Object.hasOwn') return fixedList(n.arguments[0]) ? textOf(n.arguments[1]) : null;
  if (!isMember(callee) || !['includes', 'has'].includes(callee.property.name) || !fixedList(callee.object)) return null;
  return textOf(n.arguments[0]);
}

const stops = (node) => Boolean(node) && (node.type === 'ReturnStatement' || node.type === 'ThrowStatement' || node.type === 'ContinueStatement'
  || (node.type === 'BlockStatement' && node.body.some(stops)));

/** Where a name is known to be one of a fixed list: [{ text, from, to }]. */
export function allowListed(program, scopes) {
  const context = { scopes };
  const out = [];
  walk(program, (node, ancestors) => {
    if (node.type !== 'IfStatement' && node.type !== 'ConditionalExpression') return true;
    const chain = [program, ...ancestors.filter(isFunction)];
    let test = unwrap(node.test);
    const negated = test.type === 'UnaryExpression' && test.operator === '!';
    if (negated) test = unwrap(test.argument);
    const text = listTest(test, chain, context);
    if (!text) return true;
    const inside = negated ? node.alternate : node.consequent;
    if (inside) out.push({ text, from: inside.start, to: inside.end });
    const block = ancestors.at(-1);
    if (node.type === 'IfStatement' && negated && stops(node.consequent) && block) out.push({ text, from: node.end, to: block.end });
    return true;
  });
  return out;
}

const FILE_READ = /(^|\.)(?:readFile|readFileSync|createReadStream)$/;
const LISTING = /(^|\.)(?:readdir|readdirSync)$/;
const PATHISH = /^(?:path\.\w+|join|resolve|dirname|fileURLToPath|process\.cwd|url\.fileURLToPath|Buffer\.from|String|JSON\.stringify|Buffer\.concat|Promise\.all)$/;

/**
 * The origin of an expression. context: { scopes, listed, imported(name) -> origin | null, fileTrust(pathNode, chain) }.
 * seen stops cycles.
 */
export function originOf(node, chain, context, seen = new Set()) {
  const n = unwrap(node);
  if (!n) return CONST;
  if (seen.size > 40) return UNKNOWN;
  const of = (child, at = chain) => originOf(child, at, context, seen);
  const text = textOf(n);
  if (text && context.listed?.some((g) => g.text === text && n.start >= g.from && n.start < g.to)) return CONST;
  switch (n.type) {
    case 'StringLiteral': case 'NumericLiteral': case 'BooleanLiteral': case 'NullLiteral': case 'RegExpLiteral': case 'MetaProperty': return CONST;
    case 'TemplateLiteral': return worst(n.expressions.map((e) => of(e)));
    case 'BinaryExpression': case 'LogicalExpression': return worst([of(n.left), of(n.right)]);
    case 'ConditionalExpression': return worst([of(n.consequent), of(n.alternate)]);
    case 'ArrayExpression': return worst(n.elements.filter(Boolean).map((e) => of(e.argument ?? e)));
    case 'ObjectExpression': return worst(n.properties.map((p) => of(p.argument ?? p.value)));
    case 'ArrowFunctionExpression': case 'FunctionExpression': return CONST;
    case 'Identifier': {
      if (n.name === '__dirname' || n.name === '__filename' || n.name === 'undefined') return CONST;
      const found = lookup(context.scopes, chain, n.name);
      if (!found) return context.imported(n.name) ?? UNKNOWN;
      if (seen.has(found.entry)) return CONST;
      seen.add(found.entry);
      const { param, values, changes } = found.entry;
      const parts = values.map((v) => of(v, found.chain));
      // A list or object that starts empty only ever holds what was put in later, which VSG may not see.
      const empty = values.some((v) => {
        const u = unwrap(v);
        return (u.type === 'ArrayExpression' && !u.elements.length) || (u.type === 'ObjectExpression' && !u.properties.length)
          || (u.type === 'NewExpression' && /^(?:Map|Set|Array|Object)$/.test(u.callee.name ?? '') && !u.arguments.length);
      });
      // A container that is changed after it is made is not a constant any more.
      if (changes.length || empty) parts.push(UNKNOWN, ...changes.map((c) => of(c.value, c.chain)));
      const result = worst(param ? [param, ...parts] : parts.length ? parts : [UNKNOWN]);
      seen.delete(found.entry);
      return result;
    }
    case 'MemberExpression': case 'OptionalMemberExpression': {
      const name = dottedName(n) ?? '';
      // Whoever runs the program chooses these, not a visitor.
      if (/^process\.(?:env|argv)\b/.test(name)) return CONST;
      if (/^(?:req|request|_req)\.(?:body|query|params|headers|cookies|files?|rawBody)\b|^ctx\.(?:request|query|params)\b/.test(name)) return REQUEST;
      return of(n.object);
    }
    case 'NewExpression': {
      const made = worst(n.arguments.map((a) => of(a.argument ?? a)));
      // new SomeClient() holds data VSG knows nothing about.
      if (/^(?:Map|Set|Array|Object|String|URL|Buffer|Uint8Array|TextDecoder)$/.test(n.callee.name ?? '')) return made;
      return worst([UNKNOWN, made]);
    }
    case 'CallExpression': case 'OptionalCallExpression': {
      const callee = unwrap(n.callee);
      const name = dottedName(callee) ?? '';
      const args = n.arguments.map((a) => a.argument ?? a);
      if (/^(?:req|request|_req|c\.req)\.(?:text|json|formData|arrayBuffer|blob)$/.test(name)) return REQUEST;
      if (FILE_READ.test(name)) {
        if (!args.length) return UNKNOWN;
        const where = of(args[0]);
        return RANK[where] > RANK.file ? where : context.fileTrust(args[0], chain);
      }
      if (LISTING.test(name)) return args.length ? of(args[0]) : UNKNOWN;
      if (PATHISH.test(name)) return worst(args.map((a) => of(a)));
      if (name === 'fetch') return args.some((a) => of(a) === REQUEST) ? REQUEST : UNKNOWN;
      // parser.xmlParse(SHEET): the parsed document is what was given, whatever the parser object is.
      if (/(^|\.)(?:xmlParse|parseXml|parseXmlString)$/.test(name) && args.length) return worst(args.map((a) => of(a)));
      const parts = [...args.map((a) => of(a)), ...(isMember(callee) ? [of(callee.object)] : [])];
      const result = worst(parts);
      if (result === REQUEST) return REQUEST;
      // A method that only rearranges a constant (TEMPLATE.replace(...)) stays constant; any other call of unknown code does not.
      if (isMember(callee) && PURE_METHODS.has(callee.property.name) && of(callee.object) !== UNKNOWN && RANK[result] <= RANK.file) return result;
      return UNKNOWN;
    }
    default: return UNKNOWN;
  }
}
