// AI provider libraries, hosts and the places in one file where a provider key is used.
import { KEY_LIBRARIES, packagePattern } from '../_lib/ai-libraries.mjs';
import { dottedName, lineOf, walk } from '../_lib/js-ast.mjs';
import { packageImports, visit } from '../service-role-browser/browser.mjs';
import { isCall, isMember, keyOf, lookup, objectOf, origins, propName, texts } from '../service-role-browser/trace.mjs';

export const AI_PACKAGE = packagePattern(KEY_LIBRARIES);
export const AI_IMPORT = new RegExp(`['"](?:npm:|https:\\/\\/(?:esm\\.sh\\/(?:v\\d+\\/)?|esm\\.run\\/|cdn\\.jsdelivr\\.net\\/npm\\/|unpkg\\.com\\/|cdn\\.skypack\\.dev\\/))?(?:${KEY_LIBRARIES.join('|').replaceAll('[^/]+', '[\\w-]+')})(?:[/@?][^'"\\n]*)?['"]`);
const HOSTS = ['api.openai.com', 'api.anthropic.com', 'generativelanguage.googleapis.com', 'api.mistral.ai', 'api.groq.com', 'api.cohere.com', 'api.replicate.com', 'openrouter.ai', 'api.together.xyz', 'api.x.ai', 'api.deepseek.com', 'api.perplexity.ai'];
export const HOST_TEXT = new RegExp(`(?<![\\w.-])(?:${HOSTS.map((h) => h.replaceAll('.', '\\.')).join('|')})(?![\\w-]|\\.[a-z])`, 'i');
export const REQUEST_TEXT = /\bfetch\b|\$fetch\b|\bofetch\b|\bfetchEventSource\b|\baxios\b|\bXMLHttpRequest\b|\.(?:get|post|put|patch|request)\s*[<(]/;
const LOCAL = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal)$/i;
const AUTH_HEADER = /^(?:authorization|x-api-key|x-goog-api-key)$/i;
const KEY_OPTIONS = ['apiKey', 'token', 'auth', 'openAIApiKey', 'anthropicApiKey', 'authToken'];
const CONSTRUCTORS = {
  openai: /^(?:default|OpenAI|AzureOpenAI|Configuration)$/,
  '@anthropic-ai/sdk': /^(?:default|Anthropic)$/,
  '@google/generative-ai': /^(?:GoogleGenerativeAI|GoogleAIFileManager)$/,
  '@google/genai': /^GoogleGenAI$/,
  '@mistralai/mistralai': /^(?:default|Mistral|MistralClient)$/,
  'groq-sdk': /^(?:default|Groq)$/,
  'cohere-ai': /^CohereClient(?:V2)?$/,
  replicate: /^(?:default|Replicate)$/,
};
const constructorOf = (pkg, name) => CONSTRUCTORS[pkg]?.test(name)
  || (/^@ai-sdk\/|^@openrouter\//.test(pkg) && /^create[A-Z]/.test(name))
  || (/^@?langchain(?:\/|$)/.test(pkg) && /^(?:Chat[A-Z]\w*|OpenAI\w*|Anthropic\w*|GoogleGenerativeAI\w*)$/.test(name));

const hostOf = (url) => /^\s*(?:https?|wss?):\/\/(?:[^/@\s]*@)?(\[[^\]]+\]|[^/?#:\s\u0001]+)/i.exec(url)?.[1]?.toLowerCase() ?? null;

/** 'baked' (ships inside the app), 'user' (the person typed it) or 'unknown'. */
function sourceOf(list) {
  const baked = list.find((o) => o.kind === 'env' || o.kind === 'literal');
  if (baked) return { key: 'baked', from: baked.kind === 'env' ? (/^\w{3,80}$/.test(baked.name ?? '') ? `the environment variable ${baked.name}` : 'an environment variable') : 'text written in the code' };
  const unknown = list.some((o) => o.kind === 'unknown') || !list.some((o) => o.kind === 'user');
  return unknown ? { key: 'unknown', from: 'a value VSG cannot trace' } : { key: 'user', from: 'a value the user typed' };
}

/**
 * A property of an object literal by name, also when it arrives through a spread: { value, scope, ref } or null.
 * `opaque` is set on the result list when a spread could not be read, so the property may be in it.
 */
function property(object, names, depth = 0) {
  let found = null;
  for (const p of object?.node.properties ?? []) {
    if (p.type === 'ObjectProperty' && names.includes(keyOf(p))) found = { value: p.value, scope: object.scope, ref: object.ref };
    else if (p.type === 'SpreadElement' && depth < 3) found = property(objectOf(p.argument, object.scope, object.ref), names, depth + 1) ?? found;
  }
  return found;
}

/** True when an object has a part that cannot be read: a spread of something unknown, or a computed name. */
function hidden(object, depth = 0) {
  return object.node.properties.some((p) => {
    if (p.type === 'SpreadElement') {
      for (const part of branches(p.argument)) {
        const inner = objectOf(part, object.scope, object.ref);
        if (!inner || depth >= 3 || hidden(inner, depth + 1)) return true;
      }
      return false;
    }
    return p.computed === true;
  });
}
/** The object values a spread can stand for; "cond && { ... }" and "a ? b : c" give each side that can be spread. */
function branches(node) {
  if (node.type === 'LogicalExpression') return node.operator === '&&' ? branches(node.right) : [...branches(node.left), ...branches(node.right)];
  if (node.type === 'ConditionalExpression') return [...branches(node.consequent), ...branches(node.alternate)];
  return node.type === 'NullLiteral' || (node.type === 'Identifier' && node.name === 'undefined') ? [] : [node];
}

/** Where a client sends its requests: 'provider' (the default), 'local' or 'other'. */
function destination(options, ref) {
  let base = property(options, ['baseURL', 'baseUrl', 'serverURL']);
  if (!base) {
    const nested = property(options, ['configuration', 'httpOptions']);
    base = nested ? property(objectOf(nested.value, nested.scope, nested.ref), ['baseURL', 'baseUrl']) : null;
  }
  if (!base) return 'provider';
  const urls = texts(base.value, base.scope, base.ref ?? ref).filter(Boolean);
  const hosts = urls.map(hostOf);
  if (hosts.some((h) => h && HOSTS.includes(h))) return 'provider';
  // local only when every address it can be is local: "env.URL || localhost" points elsewhere in production
  if (hosts.length && hosts.every((h) => h && LOCAL.test(h))) return 'local';
  return urls.length ? 'other' : 'provider';
}

/** 'bad' | 'maybe' | 'safe', and why, for one constructor call. */
function judgeClient(node, scope, ref, constructor) {
  const positional = /^(?:GoogleGenerativeAI|GoogleAIFileManager|MistralClient)$/.test(constructor);
  const first = node.arguments[0];
  let options = positional ? null : objectOf(first, scope, ref);
  let keyNode = positional ? first : null;
  let keyScope = scope;
  let keyRef = ref;
  let allow = false;
  let opaque = false;
  if (options) {
    const found = property(options, KEY_OPTIONS);
    if (found) { keyNode = found.value; keyScope = found.scope; keyRef = found.ref; }
    else opaque = hidden(options);
    const flag = property(options, ['dangerouslyAllowBrowser']);
    allow = flag?.value.type === 'BooleanLiteral' && flag.value.value === true;
  } else if (!positional && first) opaque = true;
  const source = keyNode ? sourceOf(origins(keyNode, keyScope, keyRef)) : { key: opaque ? 'unknown' : 'none', from: 'a value VSG cannot trace' };
  const to = options ? destination(options, ref) : 'provider';
  if (to === 'local' || source.key === 'user') return { level: 'safe' };
  if (to === 'other') return { level: 'maybe', why: 'proxy', allow, ...source };
  // with the flag set and no key given, the library reads its own environment variable
  if (allow && (source.key === 'baked' || source.key === 'none')) return { level: 'bad', why: 'allow', allow, ...source, from: source.key === 'baked' ? source.from : 'the environment variable the library reads by itself' };
  if (source.key === 'baked') return { level: 'bad', why: 'client', allow, ...source };
  return { level: 'maybe', why: 'untraced', allow, ...source };
}

const isNothing = (node) => !node || node.type === 'NullLiteral' || (node.type === 'Identifier' && node.name === 'undefined');

/**
 * The key headers of a request: { found: [{ value, scope, ref }], opaque }. `opaque` means some headers could not be read, so a
 * key may be among them.
 */
function headersOf(value, scope, ref, out = { found: [], opaque: false }, depth = 0) {
  if (isNothing(value)) return out;
  const object = objectOf(value, scope, ref);
  if (object) {
    for (const p of object.node.properties) {
      if (p.type === 'SpreadElement') {
        if (depth >= 3) out.opaque = true;
        else for (const part of branches(p.argument)) headersOf(part, object.scope, object.ref, out, depth + 1);
      } else if (p.computed) out.opaque = true;
      else if (p.type === 'ObjectProperty' && AUTH_HEADER.test(keyOf(p) ?? '')) out.found.push({ value: p.value, scope: object.scope, ref: object.ref });
    }
  } else if (!(value.type === 'NewExpression' && value.callee.name === 'Headers' && !value.arguments.length)) out.opaque = true;
  if (value.type === 'Identifier') {
    visit(ref.program, (n, at) => {
      if (n.type === 'AssignmentExpression' && isMember(n.left) && n.left.object.name === value.name && AUTH_HEADER.test(propName(n.left) ?? '')) out.found.push({ value: n.right, scope: at, ref });
      else if (isCall(n) && /^(?:set|append)$/.test(isMember(n.callee) ? propName(n.callee) ?? '' : '') && n.callee.object.name === value.name && AUTH_HEADER.test(n.arguments[0]?.value ?? '')) out.found.push({ value: n.arguments[1], scope: at, ref });
    });
  }
  return out;
}

/** The headers of a request or client config, spreads included. */
function configHeaders(config) {
  if (!config) return { found: [], opaque: false };
  const h = property(config, ['headers']);
  if (h) return headersOf(h.value, h.scope, h.ref);
  return { found: [], opaque: hidden(config) };
}

/** Values given to url.searchParams.set('key', ...) for this URL variable. */
function searchKeys(urlNode, scope, ref) {
  let node = urlNode;
  if (isCall(node) && isMember(node.callee) && /^(?:toString|href)$/.test(propName(node.callee) ?? '')) node = node.callee.object;
  if (isMember(node) && propName(node) === 'href') node = node.object;
  if (node?.type !== 'Identifier') return [];
  const out = [];
  visit(ref.program, (n, at) => {
    if (isCall(n) && /^(?:set|append)$/.test((dottedName(n.callee) ?? '').split(`${node.name}.searchParams.`)[1] ?? '')
      && /^(?:key|api_key|apikey)$/i.test(n.arguments[0]?.value ?? '')) out.push(sourceOf(origins(n.arguments[1], at, ref)));
  });
  return out;
}

/** The expression written after "key=" in a URL built from a template or with "+". */
function queryKey(url) {
  if (url?.type === 'TemplateLiteral') {
    const i = url.quasis.findIndex((q) => /[?&]key=$/.test(q.value.cooked ?? ''));
    if (i >= 0) return url.expressions[i] ?? null;
  }
  if (url?.type === 'BinaryExpression' && url.operator === '+') {
    if (url.left.type === 'StringLiteral' ? /[?&]key=$/.test(url.left.value) : url.left.type === 'BinaryExpression' && /[?&]key=$/.test(url.left.right?.value ?? '')) return url.right;
    return queryKey(url.left) ?? queryKey(url.right);
  }
  return null;
}

/**
 * For a request to a provider host: { verdict } where verdict is null when it carries no credentials. Null when it is not a
 * request to a provider host at all.
 */
function judgeRequest(urls, urlNode, headers, scope, ref) {
  const host = urls.map(hostOf).find((h) => h && HOSTS.includes(h));
  if (!host) return null;
  const sources = headers.found.map((h) => sourceOf(origins(h.value, h.scope, h.ref)));
  sources.push(...searchKeys(urlNode, scope, ref));
  const written = urls.find((u) => /[?&]key=[^\u0001&#]/.test(u));
  if (written) sources.push({ key: 'baked', from: 'text written in the code' });
  else if (urls.some((u) => /[?&]key=/.test(u))) {
    let node = urlNode;
    if (node?.type === 'Identifier') { const hit = lookup(node.name, scope); if (hit?.kind === 'var') node = hit.init; }
    const value = queryKey(node);
    sources.push(value ? sourceOf(origins(value, scope, ref)) : { key: 'unknown', from: 'a value VSG cannot trace' });
  }
  if (!sources.length) {
    return { verdict: headers.opaque ? { level: 'maybe', why: 'headers', host, key: 'unknown', from: 'headers VSG cannot read' } : null };
  }
  const pick = sources.find((s) => s.key === 'baked') ?? sources.find((s) => s.key === 'unknown') ?? (headers.opaque ? { key: 'unknown', from: 'headers VSG cannot read' } : sources[0]);
  return { verdict: { level: pick.key === 'baked' ? 'bad' : pick.key === 'unknown' ? 'maybe' : 'safe', why: pick.key === 'baked' ? 'request' : 'requestUntraced', host, ...pick } };
}

/** axios.create(...) behind a name, in this file or imported: { config } or null. */
function axiosInstance(name, scope, ref) {
  const hit = lookup(name, scope);
  let value = null;
  if (hit?.kind === 'var' && hit.property === null) value = { node: hit.init, scope: hit.scope, ref };
  else if (hit?.kind === 'import') {
    const other = ref.project.imported(ref.file, hit.source, hit.imported);
    if (other.type === 'binding' && other.binding.node) value = { node: other.binding.node, scope: [other.module.program], ref: { ...ref, file: other.module.file, program: other.module.program } };
  }
  const node = value?.node?.type === 'TSAsExpression' ? value.node.expression : value?.node;
  if (!isCall(node) || !/^axios\.create$/.test(dottedName(node.callee) ?? '')) return null;
  return { config: objectOf(node.arguments[0], value.scope, value.ref), name, ref: value.ref };
}

/** Key headers set on `<name>.defaults.headers...` anywhere in a file. */
function defaultHeaders(name, ref) {
  const found = [];
  visit(ref.program, (n, at) => {
    if (n.type === 'AssignmentExpression' && isMember(n.left) && AUTH_HEADER.test(propName(n.left) ?? '') && (dottedName(n.left.object) ?? '').startsWith(`${name}.defaults.headers`)) found.push({ value: n.right, scope: at, ref });
  });
  return found;
}

/** Every provider client and provider request in one file: { uses: [{ line, level, why, what, from, host, place }], handled }. */
export function usesIn(view, file, program) {
  const imports = packageImports(program);
  const ref = { file, program, project: view.project, view };
  const out = [];
  let handled = false; // a request to a provider was read, with or without credentials
  const add = (node, scope, what, verdict) => {
    if (verdict) out.push({ ...verdict, what, line: lineOf(node) ?? 1, start: node.start, place: view.placeOf(file, node, scope) });
  };
  const request = (node, scope, what, result) => {
    if (!result) return;
    handled = true;
    add(node, scope, what, result.verdict);
  };
  const instances = new Map(); // new XMLHttpRequest() variables
  const later = [];
  visit(program, (node, scope) => {
    if (!isCall(node)) {
      if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init?.type === 'NewExpression' && node.init.callee.name === 'XMLHttpRequest') instances.set(node.id.name, { type: 'xhr' });
      return;
    }
    later.push({ node, scope });
  });
  for (const { node, scope } of later) {
    const name = dottedName(node.callee);
    if (!name) continue;
    const [head, second] = name.split('.');
    const from = imports.get(head);
    const called = second ?? from?.imported;
    if (from && called && name.split('.').length <= 2 && constructorOf(from.pkg, called)) {
      const shown = called === 'default' ? head : called;
      add(node, scope, `${node.type === 'NewExpression' ? 'new ' : ''}${shown}(...)`, judgeClient(node, scope, ref, shown));
      continue;
    }
    const args = node.arguments;
    if (/^(?:(?:window|globalThis|self)\.)?(?:fetch|\$fetch|ofetch|fetchEventSource)$/.test(name)) {
      let url = args[0];
      let second2 = args[1];
      if (url?.type === 'NewExpression' && url.callee.name === 'Request') { second2 = url.arguments[1]; url = url.arguments[0]; }
      const init = objectOf(second2, scope, ref);
      const headers = init ? configHeaders(init) : { found: [], opaque: !isNothing(second2) };
      request(node, scope, name.replace(/^.*\./, ''), judgeRequest(texts(url, scope, ref), url, headers, scope, ref));
      continue;
    }
    const xhr = instances.get(head);
    if (xhr && second === 'open') {
      const found = later.filter((c) => dottedName(c.node.callee) === `${head}.setRequestHeader` && AUTH_HEADER.test(c.node.arguments[0]?.value ?? ''))
        .map((c) => ({ value: c.node.arguments[1], scope: c.scope, ref }));
      request(node, scope, 'XMLHttpRequest', judgeRequest(texts(args[1], scope, ref), args[1], { found, opaque: false }, scope, ref));
      continue;
    }
    const plain = from?.pkg === 'axios' && name.split('.').length <= 2;
    const instance = !plain && name.split('.').length <= 2 ? axiosInstance(head, scope, ref) : null;
    if (!plain && !instance) continue;
    const method = second ?? 'request';
    if (!/^(?:request|get|post|put|patch|delete)$/.test(method)) continue;
    const whole = method === 'request' ? objectOf(args[0], scope, ref) : null;
    const given = args[/^(?:post|put|patch)$/.test(method) ? 2 : 1];
    const config = whole ?? objectOf(given, scope, ref);
    const urlProperty = property(whole, ['url']);
    const url = whole ? urlProperty?.value : args[0];
    const base = instance?.config;
    const baseProperty = property(base, ['baseURL']) ?? property(config, ['baseURL']);
    let urls = url ? texts(url, scope, ref) : [''];
    if (baseProperty && !urls.some(hostOf)) {
      const prefixes = texts(baseProperty.value, baseProperty.scope, baseProperty.ref);
      urls = prefixes.flatMap((p) => urls.map((u) => p + u));
    }
    const parts = [configHeaders(config), configHeaders(base)];
    const found = [...parts.flatMap((p) => p.found), ...defaultHeaders(head, ref), ...(instance && instance.ref.file !== file ? defaultHeaders(head, instance.ref) : [])];
    const opaque = parts.some((p) => p.opaque) || (!config && !isNothing(method === 'request' ? args[0] : given)) || (Boolean(instance) && !base && Boolean(instance.ref));
    request(node, scope, 'axios', judgeRequest(urls, url, { found, opaque }, scope, ref));
  }
  return { uses: out.sort((a, b) => a.start - b.start), handled };
}

/** A provider address written as a value in code (not a link or page text): the first such node, or null. */
export function providerAddress(program) {
  let hit = null;
  walk(program, (node, ancestors) => {
    if (hit || node.type.startsWith('TS')) return !hit;
    const value = node.type === 'StringLiteral' ? node.value : node.type === 'TemplateLiteral' ? node.quasis[0]?.value.cooked ?? '' : null;
    if (value === null || !HOSTS.includes(hostOf(value))) return true;
    const parent = ancestors[ancestors.length - 1];
    const link = ancestors.some((a) => a.type === 'JSXAttribute' && /^(?:href|src|placeholder|title|alt)$/.test(a.name.name ?? ''));
    if (!link && !(parent?.type === 'ObjectProperty' && /^(?:href|docs|docsUrl|link|website|helpUrl|keyUrl|getKeyUrl|signupUrl)$/i.test(keyOf(parent) ?? ''))) hit = node;
    return !hit;
  });
  return hit;
}
