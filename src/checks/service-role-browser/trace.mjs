// Where a value in the code comes from: an environment variable, text written in the code, something the user typed, or unknown.
// Shared by service-role-browser and ai-key-browser. Works on syntax trees only; nothing from the project is run.
import { dottedName, isFunction, unwrap, walk } from '../_lib/js-ast.mjs';

export const isCall = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression' || n?.type === 'NewExpression';
export const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
export const propName = (n) => (n.property.type === 'StringLiteral' ? n.property.value : n.computed ? null : n.property.name ?? null);
export const keyOf = (p) => (p.computed ? null : p.key?.name ?? (typeof p.key?.value === 'string' ? p.key.value : null));
const MAX_DEPTH = 8;

const FORM_OBJECT = /^(?:form|formData|formValues|values|formState|fields)$/i;
const USER_STORE = /(?:^|\.)(?:localStorage|sessionStorage|localforage|AsyncStorage|SecureStore)\.(?:getItem|getItemAsync)$|^(?:formData|form|data)\.get$|^(?:window\.)?prompt$/;
const ENV_MODULE = /^(?:@env|react-native-dotenv|\$env\/)/;

const namesIn = (pattern, property = null, out = []) => {
  if (!pattern) return out;
  if (pattern.type === 'Identifier') out.push({ name: pattern.name, property });
  else if (pattern.type === 'ObjectPattern') for (const p of pattern.properties) namesIn(p.type === 'RestElement' ? p.argument : p.value, keyOf(p), out);
  else if (pattern.type === 'ArrayPattern') pattern.elements.forEach((e, i) => namesIn(e, i, out));
  else if (pattern.type === 'AssignmentPattern') namesIn(pattern.left, property, out);
  else if (pattern.type === 'RestElement') namesIn(pattern.argument, property, out);
  else if (pattern.type === 'TSParameterProperty') namesIn(pattern.parameter, property, out);
  return out;
};

/** The declaration of `name` visible from a node whose ancestors are `scope` (root first), or null. */
export function lookup(name, scope) {
  for (let i = scope.length - 1; i >= 0; i--) {
    const node = scope[i];
    if (isFunction(node)) {
      for (const param of node.params) if (namesIn(param).some((e) => e.name === name)) return { kind: 'param', scope: scope.slice(0, i + 1) };
    }
    const body = node.type === 'Program' || node.type === 'BlockStatement' ? node.body : null;
    if (!body) continue;
    for (let statement of body) {
      if (statement.type === 'ExportNamedDeclaration' && statement.declaration) statement = statement.declaration;
      if (statement.type === 'VariableDeclaration') {
        for (const d of statement.declarations) {
          const hit = namesIn(d.id).find((e) => e.name === name);
          if (hit) return { kind: 'var', id: d.id, init: d.init, property: d.id.type === 'Identifier' ? null : hit.property, scope: scope.slice(0, i + 1), holder: node };
        }
      } else if (statement.type === 'FunctionDeclaration' && statement.id?.name === name) {
        return { kind: 'function', node: statement, scope: scope.slice(0, i + 1) };
      } else if (statement.type === 'ImportDeclaration') {
        const spec = statement.specifiers.find((s) => s.local.name === name);
        if (spec) {
          const imported = spec.type === 'ImportDefaultSpecifier' ? 'default' : spec.type === 'ImportNamespaceSpecifier' ? '*' : spec.imported.name ?? spec.imported.value;
          return { kind: 'import', source: statement.source.value, imported };
        }
      }
    }
  }
  return null;
}

/** `name = value` assignments made later to a `let`. */
function assignments(name, holder) {
  const out = [];
  walk(holder, (n) => { if (n.type === 'AssignmentExpression' && n.left.type === 'Identifier' && n.left.name === name) out.push(n.right); });
  return out;
}

const isEnvObject = (node) => {
  const n = unwrap(node);
  if (!isMember(n) || propName(n) !== 'env') return false;
  const owner = unwrap(n.object);
  return (owner?.type === 'Identifier' && owner.name === 'process') || (owner?.type === 'MetaProperty' && owner.meta?.name === 'import');
};

const env = (name) => [{ kind: 'env', name: typeof name === 'string' ? name : null }];
const UNKNOWN = [{ kind: 'unknown' }];
const USER = [{ kind: 'user' }];
const STATE_HOOK = /(?:^|\.)use(?:State|LocalStorage|SessionStorage|SecureStore)$|^useLocalStorageState$/;
const STORE_READ = /(?:^|\.)(?:localStorage|sessionStorage|localforage|AsyncStorage|SecureStore)\.(?:getItem|getItemAsync)$/;
const IDB_OPEN = /^(?:openDB|(?:\w+\.)?createInstance|Dexie)$/;

/** True for a read from the browser's IndexedDB: idb, idb-keyval, Dexie, localforage instances or the raw objectStore calls. */
function fromIndexedDb(node, scope, ref, depth = 0) {
  const n = unwrap(node);
  if (!isCall(n) || depth > 3) return false;
  if (n.callee.type === 'Identifier') {
    const hit = lookup(n.callee.name, scope);
    return hit?.kind === 'import' && hit.source === 'idb-keyval' && hit.imported === 'get';
  }
  if (!isMember(n.callee) || !/^(?:get|getAll|getItem|first)$/.test(propName(n.callee) ?? '')) return false;
  let root = n.callee.object;
  while (isMember(root) || isCall(root)) {
    if (isCall(root) && isMember(root.callee) && propName(root.callee) === 'objectStore') return true;
    root = unwrap(isCall(root) ? root.callee : root.object);
  }
  if (root?.type !== 'Identifier') return false;
  let hit = lookup(root.name, scope);
  let at = scope;
  if (hit?.kind === 'import') {
    const other = exportedValue(ref, hit.source, hit.imported);
    hit = other ? { kind: 'var', init: other.node, scope: other.scope } : null;
  }
  if (hit?.kind !== 'var') return false;
  at = hit.scope;
  const init = unwrap(hit.init);
  if (!isCall(init)) return false;
  if (IDB_OPEN.test(dottedName(init.callee) ?? '')) return true;
  return isMember(init.callee) && propName(init.callee) === 'objectStore';
}

function returnsOf(fn) {
  if (fn.body?.type !== 'BlockStatement') return [{ node: fn.body, scope: [] }];
  const out = [];
  const stack = [];
  walk(fn.body, (n, ancestors) => {
    if (isFunction(n)) return false;
    if (n.type === 'ReturnStatement' && n.argument) out.push({ node: n.argument, scope: [...stack, ...ancestors, n] });
    return true;
  });
  return out;
}

/**
 * Origins of an expression: [{ kind: 'env', name } | { kind: 'literal', value } | { kind: 'empty' } | { kind: 'user' } | { kind: 'unknown' }].
 * ref is { file, program, project }; scope is the chain of ancestors of the expression, root first.
 */
export function origins(node, scope, ref, depth = 0) {
  const n = unwrap(node);
  if (!n || depth > MAX_DEPTH) return UNKNOWN;
  const go = (x, s = scope, r = ref) => origins(x, s, r, depth + 1);
  switch (n.type) {
    case 'StringLiteral': return n.value ? [{ kind: 'literal', value: n.value }] : [{ kind: 'empty' }];
    case 'NullLiteral': return [{ kind: 'empty' }];
    case 'TemplateLiteral': {
      if (n.expressions.length) return n.expressions.flatMap((e) => go(e));
      const value = n.quasis[0]?.value?.cooked ?? '';
      return value ? [{ kind: 'literal', value }] : [{ kind: 'empty' }];
    }
    case 'LogicalExpression': return n.operator === '&&' ? go(n.right) : [...go(n.left), ...go(n.right)];
    case 'ConditionalExpression': return [...go(n.consequent), ...go(n.alternate)];
    case 'AssignmentExpression': return go(n.right);
    case 'BinaryExpression': {
      if (n.operator !== '+') return UNKNOWN;
      const parts = [...go(n.left), ...go(n.right)];
      const rest = parts.filter((p) => p.kind !== 'literal');
      return rest.length ? rest : parts;
    }
    case 'Identifier': return identifier(n.name, scope, ref, depth);
    case 'MemberExpression':
    case 'OptionalMemberExpression': return member(n, scope, ref, depth);
    case 'CallExpression':
    case 'OptionalCallExpression': return call(n, scope, ref, depth);
    default: return UNKNOWN;
  }
}

/** The declaration another module exports under this name: { node, scope, ref } or null. */
function exportedValue(ref, source, name) {
  const hit = ref.project.imported(ref.file, source, name);
  if (hit.type !== 'binding' || !hit.binding.node) return null;
  return { node: hit.binding.node, property: hit.binding.property, scope: [hit.module.program], ref: { ...ref, file: hit.module.file, program: hit.module.program } };
}

function identifier(name, scope, ref, depth) {
  if (name === 'undefined') return [{ kind: 'empty' }];
  const hit = lookup(name, scope);
  if (!hit) return UNKNOWN;
  if (hit.kind === 'param') {
    // inside a helper that is being followed, a parameter is the value the caller passed
    const bound = ref.args && ref.args.fn === hit.scope[hit.scope.length - 1] ? ref.args.values.get(name) : null;
    return bound ? origins(bound.node, bound.scope, bound.ref, depth + 1) : UNKNOWN;
  }
  if (hit.kind === 'import') {
    if (ENV_MODULE.test(hit.source)) return env(hit.imported);
    const other = exportedValue(ref, hit.source, hit.imported);
    if (!other) return UNKNOWN;
    if (other.property) return isEnvObject(other.node) ? env(other.property) : UNKNOWN;
    return origins(other.node, other.scope, other.ref, depth + 1);
  }
  if (hit.kind === 'function') return UNKNOWN;
  if (hit.property !== null) {
    if (hit.init && isEnvObject(hit.init)) return env(hit.property);
    const init = unwrap(hit.init);
    const callee = isCall(init) ? dottedName(init.callee) : null;
    // const [key, setKey] = useState(...): component state, judged by everything that is ever put into it
    if (callee && STATE_HOOK.test(callee) && hit.property === 0) return state(hit, null, ref, depth);
    if (init && typeof hit.property === 'string') return member({ type: 'MemberExpression', object: init, property: { type: 'Identifier', name: hit.property }, computed: false }, hit.scope, ref, depth + 1);
    return UNKNOWN;
  }
  const later = assignments(name, hit.holder);
  const values = [...(hit.init ? [hit.init] : []), ...later].flatMap((v) => origins(v, hit.scope, ref, depth + 1));
  return values.length ? values : UNKNOWN;
}

/** What a piece of component state can hold (with `name`, one field of it): the first value and everything the setter is given. */
function state(hit, name, ref, depth) {
  const init = unwrap(hit.init);
  const callee = dottedName(init.callee);
  const setter = hit.id.elements?.[1]?.name;
  const inputs = [];
  const first = init.arguments[/useState$/.test(callee) ? 0 : 1];
  if (first) inputs.push({ node: first, scope: hit.scope });
  let escaped = false;
  if (setter) {
    walk(hit.holder, (n, ancestors) => {
      if (n.type !== 'Identifier' || n.name !== setter) return true;
      const parent = ancestors[ancestors.length - 1];
      if (isCall(parent) && parent.callee === n) {
        if (parent.arguments[0]) inputs.push({ node: parent.arguments[0], scope: [...hit.scope.slice(0, -1), ...ancestors] });
      } else if (parent?.type !== 'ArrayPattern' && parent?.type !== 'ArrayExpression') escaped = true;
      return true;
    });
  }
  const from = ({ node, scope }) => {
    const n = unwrap(node);
    if (isFunction(n)) return returnsOf(n).flatMap((r) => from({ node: r.node, scope: [...scope, n, ...r.scope] }));
    if (name && n?.type === 'ObjectExpression') {
      const named = n.properties.filter((p) => p.type === 'ObjectProperty' && (keyOf(p) === name || p.computed));
      return named.flatMap((p) => origins(p.value, [...scope, n], ref, depth + 1));
    }
    return origins(n, scope, ref, depth + 1);
  };
  const values = inputs.flatMap(from);
  if (/LocalStorage|SecureStore/.test(callee) && init.arguments[0]?.type === 'StringLiteral') values.push(...stored(init.arguments[0].value, ref, depth));
  // text of a few characters is a placeholder or a reset, not a key
  const baked = values.filter((o) => o.kind === 'env' || (o.kind === 'literal' && o.value.length > 7));
  if (baked.length) return baked;
  if (escaped || values.some((o) => o.kind === 'unknown')) return UNKNOWN;
  return USER;
}

/** The values the app itself writes into browser storage under this name: a key written there is the app's key, not the visitor's. */
function stored(key, ref, depth) {
  const view = ref.view;
  if (!view || depth > 4) return [];
  if (!view.writes) {
    view.writes = [];
    for (const file of view.files) {
      if (!/\.setItem(?:Async)?\s*\(/.test(view.text(file))) continue;
      const program = view.program(file);
      if (!program) continue;
      walk(program, (n, ancestors) => {
        if (isCall(n) && /^setItem(?:Async)?$/.test(isMember(n.callee) ? propName(n.callee) ?? '' : '') && n.arguments[1]) {
          view.writes.push({ name: n.arguments[0], value: n.arguments[1], scope: [...ancestors, n], ref: { file, program, project: view.project, view } });
        }
        return true;
      });
    }
  }
  const out = [];
  for (const w of view.writes) {
    if (!texts(w.name, w.scope, w.ref).includes(key)) continue;
    let value = unwrap(w.value);
    let at = w.scope;
    const json = isCall(value) && dottedName(value.callee) === 'JSON.stringify' ? objectOf(value.arguments[0], w.scope, w.ref) : null;
    const nodes = json ? json.node.properties.filter((p) => p.type === 'ObjectProperty' && /key|token|secret/i.test(keyOf(p) ?? '')).map((p) => p.value) : [value];
    if (json) at = json.scope;
    for (value of nodes) out.push(...origins(value, at, w.ref, depth + 3).filter((o) => o.kind === 'env' || (o.kind === 'literal' && o.value.length > 7)));
  }
  return out;
}

/** The values of `this.name`: class fields, assignments in methods, or the data() of a Vue options object. */
function ownField(name, scope, ref, depth) {
  for (let i = scope.length - 1; i >= 0; i--) {
    const node = scope[i];
    const inner = scope.slice(0, i + 1);
    if (node.type === 'ClassBody') {
      const out = [];
      for (const m of node.body) if (/Property$/.test(m.type) && keyOf(m) === name && m.value) out.push(...origins(m.value, inner, ref, depth + 1));
      walk(node, (n, ancestors) => {
        if (n.type === 'AssignmentExpression' && isMember(n.left) && n.left.object.type === 'ThisExpression' && propName(n.left) === name) out.push(...origins(n.right, [...inner.slice(0, -1), ...ancestors, n], ref, depth + 1));
        return true;
      });
      return out.length ? out : UNKNOWN;
    }
    if (node.type === 'ObjectExpression') {
      const data = node.properties.find((p) => keyOf(p) === 'data' && (p.type === 'ObjectMethod' || isFunction(unwrap(p.value))));
      if (!data) continue;
      const fn = data.type === 'ObjectMethod' ? data : unwrap(data.value);
      const out = returnsOf(fn).flatMap((r) => {
        const value = unwrap(r.node);
        const hit = value?.type === 'ObjectExpression' ? value.properties.find((p) => p.type === 'ObjectProperty' && keyOf(p) === name) : null;
        return hit ? origins(hit.value, [...inner, fn, ...r.scope, value], ref, depth + 1) : [];
      });
      return out.length ? out : UNKNOWN;
    }
  }
  return UNKNOWN;
}

function member(n, scope, ref, depth) {
  const name = propName(n);
  if (isEnvObject(n.object)) return env(name);
  const chain = dottedName(n) ?? '';
  if (/(?:^|\.)(?:expoConfig|manifest|manifest2)\??\.extra\./.test(chain)) return env(name);
  if (/(?:^|\.)(?:target|currentTarget)\.value$|\.current\.value$|^document\.(?:getElementById|querySelector)\(\)\.value$/.test(chain)) return USER;
  if (name && unwrap(n.object)?.type === 'ThisExpression') return ownField(name, scope, ref, depth);
  let root = n;
  while (isMember(root)) root = unwrap(root.object);
  const hit = root?.type === 'Identifier' ? lookup(root.name, scope) : null;
  // const keyRef = useRef(value) ... keyRef.current: what the ref was given
  if (name === 'current' && unwrap(n.object) === root && hit?.kind === 'var' && /(?:^|\.)useRef$/.test(dottedName(unwrap(hit.init)?.callee) ?? '')) {
    const inputs = unwrap(hit.init).arguments.slice(0, 1);
    walk(hit.holder, (x) => { if (x.type === 'AssignmentExpression' && isMember(x.left) && x.left.object.name === root.name && propName(x.left) === 'current') inputs.push(x.right); return true; });
    const values = inputs.flatMap((v) => origins(v, hit.scope, ref, depth + 1));
    return values.length ? values : UNKNOWN;
  }
  // a field of an object written here or in another file, at any depth: config.supabase.serviceRoleKey
  const object = name ? objectOf(n.object, scope, ref, depth + 1) : null;
  if (object) {
    const property = object.node.properties.find((p) => p.type === 'ObjectProperty' && keyOf(p) === name);
    if (property) return origins(property.value, object.scope, object.ref, depth + 1);
  }
  if (root?.type === 'Identifier') {
    // a name such as "form" means typed input only when it is not an object the code itself wrote
    if (FORM_OBJECT.test(root.name) && !object && !(hit?.kind === 'var' && unwrap(hit.init)?.type === 'ObjectExpression')) {
      if (!(hit?.kind === 'var' && hit.property === 0 && STATE_HOOK.test(dottedName(unwrap(hit.init)?.callee) ?? ''))) return USER;
    }
    if (hit?.kind === 'var' && hit.property === 0 && STATE_HOOK.test(dottedName(unwrap(hit.init)?.callee) ?? '')) {
      return state(hit, unwrap(n.object) === root ? name : null, ref, depth);
    }
    // a field of something read from the visitor's state or browser storage
    if (hit?.kind === 'var') {
      const values = origins({ type: 'Identifier', name: root.name }, scope, ref, depth + 1);
      if (values.every((o) => o.kind === 'user')) return USER;
    }
  }
  // env.OPENAI_API_KEY, the style of validated settings modules
  if (name && /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(name) && /(?:^|\.)(?:env|config|ENV|Config|CONFIG)\./.test(chain)) return env(name);
  return UNKNOWN;
}

/** The function a plain call names, here or in another file: { fn, scope, ref } or null. */
function functionOf(callee, scope, ref) {
  if (callee.type !== 'Identifier') return null;
  const hit = lookup(callee.name, scope);
  if (hit?.kind === 'function') return { fn: hit.node, scope: hit.scope, ref };
  if (hit?.kind === 'var' && isFunction(unwrap(hit.init))) return { fn: unwrap(hit.init), scope: hit.scope, ref };
  if (hit?.kind === 'import') {
    const other = exportedValue(ref, hit.source, hit.imported);
    if (other && isFunction(unwrap(other.node))) return { fn: unwrap(other.node), scope: other.scope, ref: other.ref };
  }
  return null;
}

/** The ref to follow a helper with: its parameters stand for the arguments of this call. */
function withArgs(found, call, scope, ref) {
  const values = new Map();
  found.fn.params.forEach((p, i) => {
    const id = p.type === 'AssignmentPattern' ? p.left : p;
    if (id.type === 'Identifier' && call.arguments[i]) values.set(id.name, { node: call.arguments[i], scope, ref });
  });
  return { ...found.ref, args: { fn: found.fn, values } };
}

function call(n, scope, ref, depth) {
  const callee = dottedName(n.callee) ?? '';
  const first = n.arguments[0];
  if (/^Deno\.env\.get$/.test(callee) && first?.type === 'StringLiteral') return env(first.value);
  if (STORE_READ.test(callee) && first) {
    const own = texts(first, scope, ref).flatMap((key) => stored(key, ref, depth));
    return own.length ? own : USER;
  }
  if (USER_STORE.test(callee) || fromIndexedDb(n, scope, ref)) return USER;
  // stored settings, with a fallback such as '{}' that is not itself a key
  if (callee === 'JSON.parse' && first) {
    const stored = origins(first, scope, ref, depth + 1);
    return stored.some((o) => o.kind === 'user') ? stored.filter((o) => o.kind !== 'literal') : stored;
  }
  // an element of the page: what is read from it is what the visitor entered
  if (/^document\.(?:getElementById|querySelector)$/.test(callee)) return USER;
  if (isMember(n.callee) && /^(?:trim|toString|replace|replaceAll)$/.test(propName(n.callee) ?? '')) return origins(n.callee.object, scope, ref, depth + 1);
  if (callee === 'String' && first) return origins(first, scope, ref, depth + 1);
  if (first?.type === 'StringLiteral' && /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(first.value) && /env|config|secret|require/i.test(callee)) return env(first.value);
  // a helper that returns the value: follow what it returns
  const found = functionOf(n.callee, scope, ref);
  if (found) {
    const inner = withArgs(found, n, scope, ref);
    const values = returnsOf(found.fn).flatMap((r) => origins(r.node, [...found.scope, found.fn, ...r.scope], inner, depth + 1));
    if (values.length) return values;
  }
  return UNKNOWN;
}

/** The possible texts of a string expression; a part that cannot be known is written as "\u0001". */
export function texts(node, scope, ref, depth = 0) {
  const n = unwrap(node);
  const HOLE = ['\u0001'];
  if (!n || depth > MAX_DEPTH) return HOLE;
  const join = (a, b) => a.flatMap((x) => b.map((y) => x + y)).slice(0, 8);
  const go = (x, s = scope, r = ref) => texts(x, s, r, depth + 1);
  if (n.type === 'StringLiteral') return [n.value];
  if (n.type === 'TemplateLiteral') return n.quasis.reduce((out, q, i) => join(join(out, [q.value.cooked ?? '']), i < n.expressions.length ? go(n.expressions[i]) : ['']), ['']);
  if (n.type === 'BinaryExpression' && n.operator === '+') return join(go(n.left), go(n.right));
  if (n.type === 'LogicalExpression') return [...go(n.left), ...go(n.right)];
  if (n.type === 'ConditionalExpression') return [...go(n.consequent), ...go(n.alternate)];
  if (n.type === 'NewExpression' && n.callee.name === 'URL') return go(n.arguments[0]);
  if (n.type === 'Identifier') {
    const hit = lookup(n.name, scope);
    if (hit?.kind === 'var' && hit.property === null && hit.init) return go(hit.init, hit.scope);
    if (hit?.kind === 'import') {
      const other = exportedValue(ref, hit.source, hit.imported);
      if (other && !other.property) return go(other.node, other.scope, other.ref);
    }
    return HOLE;
  }
  if (isMember(n) && !isEnvObject(n.object)) {
    const object = unwrap(n.object);
    // this.baseUrl, written as a class field
    if (object?.type === 'ThisExpression') {
      const at = scope.findLastIndex((a) => a.type === 'ClassBody');
      const field = at < 0 ? null : scope[at].body.find((m) => /Property$/.test(m.type) && keyOf(m) === propName(n) && m.value);
      return field ? go(field.value, scope.slice(0, at + 1)) : HOLE;
    }
    if (object?.type === 'Identifier') {
      const hit = lookup(object.name, scope);
      let value = hit?.kind === 'var' ? { node: hit.init, scope: hit.scope, ref } : hit?.kind === 'import' ? exportedValue(ref, hit.source, hit.imported) : null;
      const literal = unwrap(value?.node);
      if (literal?.type === 'ObjectExpression') {
        const property = literal.properties.find((p) => p.type === 'ObjectProperty' && keyOf(p) === propName(n));
        if (property) return go(property.value, value.scope, value.ref);
      }
    }
  }
  return HOLE;
}

/** The object literal an expression stands for (through same-file variables and imports), or null. */
export function objectOf(node, scope, ref, depth = 0) {
  const n = unwrap(node);
  if (!n || depth > MAX_DEPTH) return null;
  if (n.type === 'ObjectExpression') return { node: n, scope: [...scope, n], ref };
  if (n.type === 'NewExpression' && n.callee.name === 'Headers') return objectOf(n.arguments[0], scope, ref, depth + 1);
  if (isMember(n) && !isEnvObject(n.object)) {
    const owner = objectOf(n.object, scope, ref, depth + 1);
    const property = owner?.node.properties.find((p) => p.type === 'ObjectProperty' && keyOf(p) === propName(n));
    return property ? objectOf(property.value, owner.scope, owner.ref, depth + 1) : null;
  }
  if (isCall(n)) {
    if (dottedName(n.callee) === 'Object.freeze') return objectOf(n.arguments[0], scope, ref, depth + 1);
    // a helper that builds the object
    const found = functionOf(n.callee, scope, ref);
    if (found) {
      const inner = withArgs(found, n, scope, ref);
      for (const r of returnsOf(found.fn)) {
        const object = objectOf(r.node, [...found.scope, found.fn, ...r.scope], inner, depth + 1);
        if (object) return object;
      }
    }
  }
  if (n.type === 'Identifier') {
    const hit = lookup(n.name, scope);
    if (hit?.kind === 'var' && hit.property === null) return objectOf(hit.init, hit.scope, ref, depth + 1);
    if (hit?.kind === 'import') {
      const other = exportedValue(ref, hit.source, hit.imported);
      if (other) return objectOf(other.node, other.scope, other.ref, depth + 1);
    }
  }
  return null;
}
