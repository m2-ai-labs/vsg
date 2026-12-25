// Where environment variables are defined and read. Pure functions over file text; nothing is run or imported.
// Each returns plain records; `value` is the raw text next to a name and must be classified and dropped by the caller.
import { parseSource, walk, unwrap, lineOf } from '../_lib/js-ast.mjs';
import { PUBLIC_NAMES, isPublicEnvName, isSwitchName, nameClass } from './values.mjs';

const ENV_USE = [
  /(?:process\.env|import\.meta\.env)\??\.([A-Za-z_]\w*)/g,
  /(?:process\.env|import\.meta\.env)(?:\?\.)?\[\s*['"`]([A-Za-z_]\w*)['"`]\s*\]/g,
  /(?:Deno\.env\.get|os\.getenv|os\.environ\.get)\(\s*['"`]([A-Za-z_]\w*)['"`]/g,
  /os\.environ\[\s*['"]([A-Za-z_]\w*)['"]\s*\]/g,
];
const DESTRUCTURED = /\{([^{}]*)\}\s*=\s*(?:process\.env|import\.meta\.env)\b(?![.[])/g;

/** Environment variable names the source text reads: [{ name, line }]. No value is looked at. */
export function envReferences(text) {
  const out = [];
  const lineAt = (index) => text.slice(0, index).split('\n').length;
  for (const re of ENV_USE) for (const m of text.matchAll(re)) out.push({ name: m[1], line: lineAt(m.index) });
  for (const m of text.matchAll(DESTRUCTURED)) {
    for (const part of m[1].split(',')) {
      const name = /^\s*([A-Za-z_]\w*)\s*(?:[:=]|$)/.exec(part)?.[1];
      if (name) out.push({ name, line: lineAt(m.index) });
    }
  }
  return out;
}

/** Names assigned in an environment example file: [{ name, line }]. Values are never captured. */
export function envExampleNames(text) {
  return text.split(/\r?\n/).flatMap((row, i) => {
    const name = /^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=/.exec(row)?.[1];
    return name ? [{ name, line: i + 1 }] : [];
  });
}

const MAX_VALUE_LINES = 200;

/** Assignments of an environment file, including quoted values over several lines: [{ name, line, value }]. Comments are skipped. */
export function parseEnvFile(text) {
  const rows = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  const out = [];
  for (let i = 0; i < rows.length; i++) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][\w.-]*)\s*=\s*(.*)$/.exec(rows[i]);
    if (!m) continue;
    const line = i + 1;
    let value = m[2];
    const quote = /^["'`]/.exec(value)?.[0];
    if (quote) {
      const parts = [value.slice(1)];
      let j = i;
      // a value may run over several lines; the look ahead is bounded so that many unclosed quotes cannot stall the run
      while (!parts[parts.length - 1].includes(quote) && j + 1 < rows.length && j - i < MAX_VALUE_LINES) parts.push(rows[++j]);
      const body = parts.join('\n');
      const end = body.indexOf(quote);
      // an opening quote that never closes is a one-line value, not the rest of the file
      if (end < 0) value = parts[0]; else { value = body.slice(0, end); i = j; }
    } else {
      const comment = value.search(/\s#/);
      value = (comment < 0 ? value : value.slice(0, comment)).trim();
    }
    out.push({ name: m[1], line, value });
  }
  return out;
}

/** The value written after NAME on the same line: `NAME=value`, `"NAME": "value"`, `env.NAME || 'value'`, `${NAME:-value}`. */
const AFTER = /^["'`]?\]?!?\s*(?::-|\|\||\?\?|[:=](?!=))\s*(?:"([^"]*)"|'([^']*)'|`([^`]*)`|([^\s"'`,;)}\]]+))?/;

/** Public names that appear next to a value on a line, in any file: [{ name, line, value }]. */
export function lineValues(text) {
  const out = [];
  text.split(/\r?\n/).forEach((row, i) => {
    for (const m of row.matchAll(PUBLIC_NAMES)) {
      const after = AFTER.exec(row.slice(m.index + m[1].length));
      if (after) out.push({ name: m[1], line: i + 1, value: after[1] ?? after[2] ?? after[3] ?? after[4] ?? '' });
    }
  });
  return out;
}

/** Definitions in data and shell files (json, yaml, toml, sh): a name followed by ":" or "=". Comment lines do not count. */
export function dataDefinitions(text) {
  const rows = text.split(/\r?\n/).map((row) => (/^\s*(?:#|\/\/)/.test(row) ? '' : row));
  return lineValues(rows.join('\n'));
}

// ---- JavaScript and TypeScript ----
const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
const propertyName = (n) => (n.computed ? (n.property.type === 'StringLiteral' ? n.property.value : null) : n.property.name ?? null);
const keyName = (p) => (p.computed ? null : p.key?.name ?? (p.key?.type === 'StringLiteral' ? p.key.value : null));

/** True for `process.env` and `import.meta.env`. */
function isEnvObject(node) {
  const n = unwrap(node);
  if (!isMember(n) || propertyName(n) !== 'env') return false;
  const owner = unwrap(n.object);
  return (owner?.type === 'Identifier' && owner.name === 'process') || (owner?.type === 'MetaProperty' && owner.meta?.name === 'import');
}
const envReadName = (node) => { const n = unwrap(node); return isMember(n) && isEnvObject(n.object) ? propertyName(n) : null; };
const literalText = (node) => {
  const n = unwrap(node);
  if (n?.type === 'StringLiteral') return n.value;
  if (n?.type === 'TemplateLiteral' && !n.expressions.length) return n.quasis[0]?.value?.cooked ?? '';
  return null;
};

const isNothing = (n) => n?.type === 'NullLiteral' || (n?.type === 'Identifier' && n.name === 'undefined') || (n?.type === 'StringLiteral' && n.value === '');
/** True when an `if` test only asks whether variables are present. A comparison with anything else is a real use of the value. */
function isPresenceTest(node) {
  const n = unwrap(node);
  if (!n) return false;
  if (envReadName(n)) return true;
  if (n.type === 'LogicalExpression') return isPresenceTest(n.left) && isPresenceTest(n.right);
  if (n.type === 'UnaryExpression' && n.operator === '!') { const inner = unwrap(n.argument); return inner?.type === 'UnaryExpression' && inner.operator === '!' && isPresenceTest(inner.argument); }
  if (n.type === 'CallExpression' && n.callee.name === 'Boolean') return isPresenceTest(n.arguments[0]);
  if (n.type === 'BinaryExpression' && (n.operator === '!==' || n.operator === '!=')) {
    const [left, right] = [unwrap(n.left), unwrap(n.right)];
    if (left?.type === 'UnaryExpression' && left.operator === 'typeof') return envReadName(left.argument) !== null && right?.value === 'undefined';
    return (envReadName(left) !== null && isNothing(right)) || (envReadName(right) !== null && isNothing(left));
  }
  return false;
}
function stops(statement) {
  let found = false;
  walk(statement, (n) => {
    if (n.type === 'ThrowStatement') found = true;
    if (n.type === 'CallExpression' && isMember(n.callee) && n.callee.object.name === 'process' && propertyName(n.callee) === 'exit') found = true;
    return !/Function/.test(n.type);
  });
  return found;
}
/** A read inside `if (process.env.X) throw ...`: the code refuses the variable rather than using it. */
function isRefusal(node, ancestors) {
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const a = ancestors[i];
    if (a.type !== 'IfStatement') continue;
    const child = i + 1 < ancestors.length ? ancestors[i + 1] : node;
    return child === a.test && isPresenceTest(a.test) && stops(a.consequent);
  }
  return false;
}

/**
 * Reads and literal definitions of environment variables in one source file: [{ name, line, value }] (value '' when there is none).
 * Comments and plain strings that merely mention a name are not uses. Returns null when the file cannot be parsed.
 */
export function codeUses(text, file) {
  const parsed = parseSource(text, file);
  if (!parsed) return null;
  const out = [];
  const add = (name, node, value = '') => { if (name) out.push({ name, line: lineOf(node) ?? 1, value }); };
  const dynamicEnv = new Set();
  walk(parsed.ast, (node, ancestors) => {
    const parent = ancestors[ancestors.length - 1];
    if (isMember(node) && isEnvObject(node.object)) {
      if (isRefusal(node, ancestors)) return;
      const fallback = parent?.type === 'LogicalExpression' && parent.left === node && parent.operator !== '&&' ? literalText(parent.right) : null;
      // `process.env.NEXT_PUBLIC_HAS_X === 'true'` says what a switch holds
      const compared = parent?.type === 'BinaryExpression' && /^[!=]==?$/.test(parent.operator) ? literalText(parent.left === node ? parent.right : parent.left) : null;
      const flag = isSwitchName(propertyName(node) ?? '') && /^(?:true|false|0|1)$/.test(compared ?? '') ? compared : null;
      add(propertyName(node), node, fallback ?? flag ?? '');
    } else if (isMember(node) && node.object.type === 'Identifier' && dynamicEnv.has(node.object.name)) {
      add(propertyName(node), node);
    } else if (node.type === 'VariableDeclarator' && node.id.type === 'ObjectPattern' && node.init && isEnvObject(node.init)) {
      for (const p of node.id.properties) if (p.type === 'ObjectProperty') add(keyName(p), p, literalText(p.value?.right) ?? '');
    } else if (node.type === 'ImportDeclaration' && /^\$env\/(?:static|dynamic)\/public$/.test(node.source.value)) {
      for (const s of node.specifiers) {
        if (node.source.value.includes('dynamic')) dynamicEnv.add(s.local.name);
        else if (s.imported?.name) add(s.imported.name, s);
      }
    } else if (node.type === 'ObjectProperty' || (node.type === 'AssignmentExpression' && node.left.type === 'Identifier')) {
      const name = node.type === 'ObjectProperty' ? keyName(node) : node.left.name;
      const value = literalText(node.type === 'ObjectProperty' ? node.value : node.right);
      // PUBLIC_ alone is also how ordinary constants are named, so it needs an env read, not just a literal
      if (value !== null && name && isPublicEnvName(name) && !name.startsWith('PUBLIC_')) add(name, node, value);
    }
  });
  return out;
}

/** Names assigned in a Dockerfile: `ENV A=1 B="2"`, `ENV A 1`, `ARG A` and `ARG A=1`: [{ name, line, value }]. */
export function dockerDefinitions(text) {
  const out = [];
  text.split(/\r?\n/).forEach((row, i) => {
    const m = /^\s*(ENV|ARG)\s+(.+?)\s*\\?$/i.exec(row) ?? /^\s+()([A-Za-z_]\w*=.*?)\s*\\?$/.exec(row);
    if (!m) return;
    const rest = m[2];
    const plain = /^([A-Za-z_]\w*)(?:\s+(.*))?$/.exec(rest);
    if (plain) { out.push({ name: plain[1], line: i + 1, value: (plain[2] ?? '').replace(/^["']|["']$/g, '') }); return; }
    for (const pair of rest.matchAll(/([A-Za-z_]\w*)=(?:"([^"]*)"|'([^']*)'|(\S*))/g)) out.push({ name: pair[1], line: i + 1, value: pair[2] ?? pair[3] ?? pair[4] ?? '' });
  });
  return out;
}

const REFERENCE = /\b([A-Z][A-Z0-9_]*)\b["']?\s*[:=]\s*["']?\$(?:\{\{?\s*)?(?:(?:secrets|vars|env)\.)?([A-Za-z_]\w*)/g;
/** Public names filled from another variable (`NEXT_PUBLIC_X=${SERVER_NAME}`, `${{ secrets.NAME }}`): [{ name, from, line }]. */
export function publicReferences(text) {
  const out = [];
  text.split(/\r?\n/).forEach((row, i) => {
    if (/^\s*(?:#|\/\/)/.test(row)) return;
    for (const m of row.matchAll(REFERENCE)) if (isPublicEnvName(m[1]) && m[1] !== m[2]) out.push({ name: m[1], from: m[2], line: i + 1 });
  });
  return out;
}

/** Names of private variables handed to a component as an attribute: `<Pay k={process.env.SECRET} />`. */
export function attributeSecrets(text, file) {
  if (!/\.[jt]sx$|\.[cm]?js$/.test(file)) return [];
  const parsed = parseSource(text, file);
  if (!parsed) return [];
  const out = [];
  walk(parsed.ast, (node) => {
    if (node.type !== 'JSXAttribute' || node.value?.type !== 'JSXExpressionContainer') return;
    for (const name of carried(node.value.expression)) if (!isPublicEnvName(name) && nameClass(name) !== 'plain') out.push(name);
  });
  return out;
}

/** The environment variables whose VALUE an expression passes on. A test such as `!!x` or `x === 'on'` passes nothing on. */
function carried(node, loaded = new Set()) {
  const n = unwrap(node);
  if (!n) return [];
  const next = (x) => carried(x, loaded);
  const name = envReadName(n);
  if (name) return [name];
  if (isMember(n) && n.object.type === 'Identifier' && loaded.has(n.object.name)) return propertyName(n) ? [propertyName(n)] : [];
  if (n.type === 'LogicalExpression') return n.operator === '&&' ? next(n.right) : [...next(n.left), ...next(n.right)];
  if (n.type === 'ConditionalExpression') return [...next(n.consequent), ...next(n.alternate)];
  if (n.type === 'TemplateLiteral') return n.expressions.flatMap(next);
  if (n.type === 'BinaryExpression' && n.operator === '+') return [...next(n.left), ...next(n.right)];
  if (n.type === 'CallExpression' && n.callee.name === 'String') return next(n.arguments[0]);
  if (n.type === 'CallExpression' && isMember(n.callee) && n.callee.object.name === 'JSON' && propertyName(n.callee) === 'stringify') return next(n.arguments[0]);
  if (n.type === 'CallExpression' && isMember(n.callee)) return next(n.callee.object);
  return [];
}

/** True for next.config.js, .mjs, .cjs or .ts. */
export const isNextConfig = (file) => /(?:^|\/)next\.config\.(?:[cm]?js|[cm]?ts)$/.test(file);
const CONFIG_KINDS = [
  ['next', /(?:^|\/)next\.config\.(?:[cm]?js|[cm]?ts)$/],
  ['vite', /(?:^|\/)vite\.config\.(?:[cm]?js|[cm]?ts)$/],
  ['nuxt', /(?:^|\/)nuxt\.config\.(?:[cm]?js|[cm]?ts)$/],
  ['expo', /(?:^|\/)app\.config\.(?:[cm]?js|[cm]?ts|json)$|(?:^|\/)app\.json$/],
];
/** Which build tool a config file belongs to ('' when it is not one VSG reads for values copied into the app). */
export const configKind = (file) => CONFIG_KINDS.find(([, re]) => re.test(file))?.[0] ?? '';

const stripEnvPrefix = (name) => name.replace(/^(?:process\.env|import\.meta\.env)\./, '');
const isWholeEnv = (node, loaded) => {
  const n = unwrap(node);
  if (!n) return false;
  if (isEnvObject(n) || (n.type === 'Identifier' && loaded.has(n.name))) return true;
  return n.type === 'CallExpression' && isMember(n.callee) && n.callee.object.name === 'JSON' && isWholeEnv(n.arguments[0], loaded);
};

/** Inside `if (isServer) { ... }` of a webpack setting, which does not reach the browser. */
const serverOnly = (ancestors) => ancestors.some((a, i) => a.type === 'IfStatement' && a.test.type === 'Identifier' && a.test.name === 'isServer' && ancestors[i + 1] === a.consequent);

/**
 * What a build config copies into the code the browser or app receives: `env` and `publicRuntimeConfig` (Next.js), `define`
 * (Vite) and DefinePlugin, `runtimeConfig.public` (Nuxt), `extra` (Expo).
 * [{ exposedAs, from (server variable name, or null for a literal), line, value, how, kind: undefined | 'all' | 'spread' }].
 */
export function configPassthrough(text, file) {
  const kind = configKind(file);
  if (file.endsWith('.json')) return kind === 'expo' ? expoJson(text) : [];
  const parsed = parseSource(text, file);
  if (!parsed) return [];
  const out = [];
  const constants = new Map(); // name -> object written in this file
  const loaded = new Set(); // names holding the result of Vite's loadEnv
  walk(parsed.ast, (node) => {
    if (node.type !== 'VariableDeclarator' || node.id.type !== 'Identifier' || !node.init) return;
    const init = unwrap(node.init);
    if (init.type === 'ObjectExpression') constants.set(node.id.name, init);
    if (init.type === 'CallExpression' && init.callee.name === 'loadEnv') loaded.add(node.id.name);
  });
  const objectOf = (node) => {
    const n = unwrap(node);
    if (n?.type === 'ObjectExpression') return n;
    return n?.type === 'Identifier' ? constants.get(n.name) ?? null : null;
  };
  const expand = (object, how, prefix = '', depth = 0) => {
    for (const p of object.properties) {
      const line = lineOf(p) ?? 1;
      if (p.type === 'SpreadElement') {
        const inner = objectOf(p.argument);
        if (isWholeEnv(p.argument, loaded)) out.push({ exposedAs: 'process.env', from: null, line, value: '', how, kind: 'all' });
        else if (inner && depth < 3) expand(inner, how, prefix, depth + 1);
        else out.push({ exposedAs: `...${p.argument.name ?? p.argument.callee?.name ?? 'spread'}`, from: null, line, value: '', how, kind: 'spread' });
        continue;
      }
      const key = p.type === 'ObjectProperty' ? keyName(p) : null;
      if (!key) continue;
      const exposedAs = prefix + stripEnvPrefix(key);
      if (isWholeEnv(p.value, loaded)) { out.push({ exposedAs: 'process.env', from: null, line, value: '', how, kind: 'all' }); continue; }
      const value = unwrap(p.value);
      if (value?.type === 'ObjectExpression' && depth < 3) { expand(value, how, `${exposedAs}_`, depth + 1); continue; }
      const inner = value?.type === 'CallExpression' && isMember(value.callee) && value.callee.object.name === 'JSON' ? value.arguments[0] : value;
      const literal = literalText(inner);
      if (literal !== null) out.push({ exposedAs, from: null, line, value: literal, how });
      for (const from of carried(p.value, loaded)) out.push({ exposedAs, from, line, value: '', how });
    }
  };
  const take = (name, valueNode, ancestors) => {
    const object = objectOf(valueNode);
    if (kind === 'next' && (name === 'env' || name === 'publicRuntimeConfig') && object) expand(object, name === 'env' ? 'The env block in' : 'publicRuntimeConfig in');
    else if (kind === 'vite' && name === 'define' && object) expand(object, 'The define setting in');
    else if (kind === 'expo' && name === 'extra' && object) expand(object, 'The extra block in');
    else if (kind === 'nuxt' && name === 'runtimeConfig' && object) {
      const shared = object.properties.find((p) => p.type === 'ObjectProperty' && keyName(p) === 'public');
      if (shared && objectOf(shared.value)) expand(objectOf(shared.value), 'runtimeConfig.public in');
    }
  };
  walk(parsed.ast, (node, ancestors) => {
    if (node.type === 'ObjectProperty') take(keyName(node), node.value, ancestors);
    else if (node.type === 'AssignmentExpression' && isMember(node.left)) take(propertyName(node.left), node.right, ancestors);
    else if (node.type === 'NewExpression' && (node.callee.name === 'DefinePlugin' || (isMember(node.callee) && propertyName(node.callee) === 'DefinePlugin'))) {
      const object = objectOf(node.arguments[0]);
      if (object && !serverOnly(ancestors)) expand(object, 'DefinePlugin in');
    }
  });
  return out;
}

/** app.json: the values under `expo.extra` are packed into the app. */
function expoJson(text) {
  let doc;
  try { doc = JSON.parse(text.replace(/^\uFEFF/, '')); } catch { return []; }
  const out = [];
  const visit = (object, prefix, depth) => {
    for (const [key, value] of Object.entries(object ?? {})) {
      if (typeof value === 'string') {
        const at = text.indexOf(JSON.stringify(key));
        out.push({ exposedAs: prefix + key, from: null, line: at < 0 ? 1 : text.slice(0, at).split('\n').length, value, how: 'The extra block in' });
      } else if (value && typeof value === 'object' && depth < 3) visit(value, `${prefix}${key}_`, depth + 1);
    }
  };
  visit(doc?.expo?.extra, '', 0);
  return out;
}

/** Vite's `envPrefix`: which variable names are copied into the browser code. [{ prefix, line }]. */
export function vitePrefixes(text, file) {
  if (configKind(file) !== 'vite') return [];
  const parsed = parseSource(text, file);
  if (!parsed) return [];
  const out = [];
  walk(parsed.ast, (node) => {
    if (node.type !== 'ObjectProperty' || keyName(node) !== 'envPrefix') return;
    const value = unwrap(node.value);
    for (const item of value?.type === 'ArrayExpression' ? value.elements : [value]) {
      const prefix = literalText(item);
      if (prefix !== null) out.push({ prefix, line: lineOf(node) ?? 1 });
    }
  });
  return out;
}
