// Every place where a project puts a value into a page as HTML or as an address, with where that value comes from. unsafe-html and
// ai-output-html both read this list and each reports only the sinks it owns, so one sink is never reported twice.
import { cleanLine } from '../../core/findings.mjs';
import { BudgetExceeded, leftUnfinished } from '../_lib/budget.mjs';
import { dottedName, isFunction, lineOf, unwrap, walk } from '../_lib/js-ast.mjs';
import { keyName, projectFor } from '../_lib/resolve.mjs';
import { projectFiles, readText } from '../_lib/source.mjs';
import { AI_PACKAGE, createTracer, isCallNode, isMember, isThirdParty, judged as isJudged, landed, lookup, MARKUP_FILE, parseExpression, PROVIDER_HOST, propOf, rootOf, SAFE, SOURCE, union } from './values.mjs';
import { findWriters } from './writers.mjs';

// ---------------------------------------------------------------- what the project uses

const UI_PACKAGE = /^(?:react|react-dom|preact|next|vue|nuxt|svelte|@sveltejs\/kit|@angular\/core|@angular\/platform-browser|astro)$/;

function dependencies(ctx) {
  const names = [];
  for (const file of projectFiles(ctx)) {
    if (file !== 'package.json' && !file.endsWith('/package.json')) continue;
    try {
      const json = JSON.parse((readText(ctx, file) ?? '').replace(/^\uFEFF/, ''));
      for (const k of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) names.push(...Object.keys(json?.[k] ?? {}));
    } catch { /* detection reports broken manifests */ }
  }
  return names;
}

export function usesUiFramework(ctx) {
  return !!ctx.detection?.nextjs || dependencies(ctx).some((n) => UI_PACKAGE.test(n)) || projectFiles(ctx).some((f) => /\.(?:jsx|tsx|vue|svelte|astro)$/i.test(f) && isJudged(f));
}

export function usesAi(ctx) {
  return !!ctx.detection?.aiSdk || dependencies(ctx).some((n) => AI_PACKAGE.test(n))
    // a provider address, or a Deno server function that imports an AI library without a package.json entry
    || projectFiles(ctx).some((f) => {
      if (!isJudged(f)) return false;
      const text = readText(ctx, f) ?? '';
      if (PROVIDER_HOST.test(text)) return true;
      return [...text.matchAll(/\bfrom\s+['"](?:npm:|https:\/\/esm\.sh\/(?:v\d+\/)?)((?:@[\w.-]+\/)?[\w.-]+)/g)].some((m) => AI_PACKAGE.test(m[1]));
    });
}

// ---------------------------------------------------------------- cheap text tests: can a file hold a sink that matters?

const HTML_TEXT = /dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|document\.write|v-html|\{@html|set:html|bypassSecurityTrust|\.html\(|rehype-raw/;
const LINK_SINK_TEXT = /(?:\s|:)(?:href|src|action|formAction)=(?:\{|"[^"]*[A-Za-z_$])|\{(?:href|src)\}|\.(?:href|src)\s*=[^=]|\blocation\s*=[^=]|location\.(?:assign|replace)\(|window\.open\(|[Rr]outer\.(?:push|replace)\(/;
const ADDRESS_TEXT = /searchParams|SearchParams|useParams|\bparams\b|queryParam|\.query\b|location\.(?:search|hash)|document\.referrer|window\.name|onmessage|['"]message['"]|\breq\.(?:query|body)/;
const MODEL_TEXT = /useChat|useCompletion|useObject|useAssistant|generateText|streamText|generateObject|choices|output_text|generateContent|\/api\/[^'"`\s]*(?:chat|completion|generate|assistant|summar|ai\b)|\b(?:message|part|msg|source|citation)s?\b/i;
const AI_HOOK_TEXT = /\b(?:useChat|useCompletion|useObject|experimental_useObject|useAssistant)\s*(?:<[^()]*>)?\(|\bnew Chat\(/;

// ---------------------------------------------------------------- names

/** The function or component a node sits in. */
function enclosing(ancestors) {
  for (let i = ancestors.length - 1; i >= 0; i -= 1) {
    const node = ancestors[i];
    if (!isFunction(node)) continue;
    if (node.id?.name) return node.id.name;
    if (node.key) return String(keyName(node.key));
    let j = i - 1;
    // const Card = memo(forwardRef((props, ref) => ...))
    while (j >= 0 && isCallNode(ancestors[j]) && /(?:^|\.)(?:memo|forwardRef|observer|cache|defineComponent)$/.test(dottedName(ancestors[j].callee) ?? '')) j -= 1;
    const parent = ancestors[j];
    if (parent?.type === 'VariableDeclarator' && parent.id.name) return parent.id.name;
    if (parent?.type === 'ObjectProperty' || parent?.type === 'ClassProperty') return String(keyName(parent.key));
    if (parent?.type === 'ExportDefaultDeclaration') return 'default';
  }
  return 'module';
}

// ---------------------------------------------------------------- finding sinks in code

const LINK_ATTRIBUTES = new Set(['href', 'src', 'action', 'formAction']);
// A model-written address runs script only where clicking or framing it does.
const CLICKABLE = /^(?:a|area|Link|NextLink|iframe|frame|embed|object)$/;
const fixedText = (n) => !n || n.type === 'StringLiteral' || n.type === 'NumericLiteral' || (n.type === 'TemplateLiteral' && !n.expressions.length);
const isScript = (tag) => tag === 'script' || tag === 'Script';

function codeSinks(tracer, mod, add) {
  const { program } = mod;
  const markdownRaw = (opening, ancestors) => {
    const plugins = opening.attributes.find((a) => a.type === 'JSXAttribute' && a.name.name === 'rehypePlugins')?.value?.expression;
    let list = plugins;
    if (list?.type === 'Identifier') { const found = lookup(list.name, ancestors); list = unwrap(found?.decl?.init); }
    if (list?.type !== 'ArrayExpression') return false;
    const names = list.elements.map((e) => {
      const item = e?.type === 'ArrayExpression' ? e.elements[0] : e;
      return item?.type === 'Identifier' ? tracer.origin(item, ancestors, mod)?.pkg : null;
    });
    const raw = names.indexOf('rehype-raw');
    return raw >= 0 && !names.slice(raw + 1).includes('rehype-sanitize');
  };

  walk(program, (node, ancestors) => {
    const chain = () => [...ancestors, node];
    const html = (sink, expr, extra = {}) => add({ kind: 'html', sink, node, expr, chain: chain(), component: enclosing(ancestors), ...extra });
    const link = (sink, expr, extra = {}) => { if (!fixedText(expr)) add({ kind: 'link', sink, node, expr, chain: chain(), component: enclosing(ancestors), ...extra }); };

    if (node.type === 'JSXOpeningElement') {
      const tag = node.name.name ?? '';
      const imported = mod.imports.get(tag);
      if (imported?.source === 'react-markdown' && markdownRaw(node, ancestors)) {
        const exprs = node.attributes.filter((a) => a.name?.name === 'children').map((a) => a.value?.expression)
          .concat((ancestors[ancestors.length - 1]?.children ?? []).filter((c) => c.type === 'JSXExpressionContainer').map((c) => c.expression));
        html('react-markdown', { type: 'ArrayExpression', elements: exprs.filter(Boolean) });
      }
      for (const attribute of node.attributes) {
        const name = attribute.name?.name;
        const expr = attribute.value?.type === 'JSXExpressionContainer' ? attribute.value.expression : null;
        if (!expr) continue;
        if (name === 'dangerouslySetInnerHTML') {
          const own = expr.type === 'ObjectExpression' ? expr.properties.find((p) => keyName(p.key) === '__html')?.value : null;
          add({ kind: 'html', sink: name, node: attribute, expr: own ?? expr, chain: chain(), component: enclosing(ancestors), script: isScript(tag) });
        } else if (name === 'v-html' || name === 'domPropsInnerHTML' || name === 'innerHTML') {
          add({ kind: 'html', sink: name, node: attribute, expr, chain: chain(), component: enclosing(ancestors) });
        } else if (LINK_ATTRIBUTES.has(name) && !fixedText(expr)) {
          add({ kind: 'link', sink: name, node: attribute, expr, chain: chain(), component: enclosing(ancestors), clickable: CLICKABLE.test(tag) && (name === 'href' || name === 'src') });
        }
      }
    } else if (node.type === 'ObjectProperty' && keyName(node.key) === 'dangerouslySetInnerHTML') {
      html('dangerouslySetInnerHTML', node.value);
    } else if (node.type === 'ObjectProperty' && keyName(node.key) === 'innerHTML'
      && ancestors.some((a) => isCallNode(a) && /^(?:h|createVNode|createElementVNode|_createElementVNode)$/.test(a.callee.name ?? ''))) {
      // a Vue render function
      html('innerHTML', node.value);
    } else if (node.type === 'AssignmentExpression' && isMember(node.left)) {
      const key = propOf(node.left);
      const target = dottedName(node.left) ?? '';
      if (key === 'innerHTML' || key === 'outerHTML') html(key, node.right);
      else if (/^(?:(?:window|document|self|top)\.)?location(?:\.href)?$/.test(target)) link('location', node.right);
      else if (key === 'href' || key === 'src') link(key, node.right, { clickable: true });
    } else if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
      const callee = unwrap(node.callee);
      if (!isMember(callee)) return true;
      const method = propOf(callee);
      const dotted = dottedName(callee) ?? '';
      const args = node.arguments;
      const root = rootOf(callee)?.name ?? '';
      const holder = root ? unwrap(lookup(root, chain())?.decl?.init) : null;
      const alias = /^(?:(?:window|self)\.)?document$/.test(dottedName(holder) ?? '') && /^write(?:ln)?$/.test(method ?? '');
      if (method === 'insertAdjacentHTML' && args[1]) html(method, args[1]);
      else if ((/^document\.write(?:ln)?$/.test(dotted) || alias) && args.length) html('document.write', args.length > 1 ? { type: 'ArrayExpression', elements: args } : args[0]);
      else if (/^bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)$/.test(method ?? '') && args[0]) html(method, args[0], { kind: 'bypass' });
      else if (method === 'html' && args.length === 1 && /^(?:\$|jQuery|\$[A-Za-z]\w*)$/.test(root)) html('jquery.html', args[0]);
      else if (/^(?:(?:window|document)\.)?location\.(?:assign|replace)$/.test(dotted) && args[0]) link(`location.${method}`, args[0]);
      else if (/^(?:window\.)?open$/.test(dotted) && args[0]) link('window.open', args[0]);
      else if (/^(?:push|replace)$/.test(method ?? '') && /router$/i.test(root) && args[0]) {
        const to = args[0].type === 'ObjectExpression' ? args[0].properties.find((p) => keyName(p.key) === 'pathname')?.value : args[0];
        if (to) link(`router.${method}`, to);
      }
    }
    return true;
  });
}

// ---------------------------------------------------------------- finding sinks in .vue, .svelte and .astro markup

/** The text inside the braces that open at `from` - 1. */
function braced(text, from) {
  let depth = 1;
  for (let i = from; i < text.length && i < from + 5000; i += 1) {
    const c = text[i];
    if (c === '"' || c === "'" || c === '`') {
      for (i += 1; i < text.length && text[i] !== c; i += 1) if (text[i] === '\\') i += 1;
    } else if (c === '{') depth += 1;
    else if (c === '}' && (depth -= 1) === 0) return text.slice(from, i);
  }
  return null;
}

function markupSinks(mod, add) {
  const { markup } = mod;
  const found = [];
  const vue = /\.vue$/i.test(mod.file);
  for (const m of markup.matchAll(/\sv-html\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) found.push({ at: m.index + 1, kind: 'html', sink: 'v-html', source: m[1] ?? m[2] });
  if (!vue) {
    for (const m of markup.matchAll(/\{@html\s/g)) found.push({ at: m.index, kind: 'html', sink: '{@html}', source: braced(markup, m.index + m[0].length) });
    for (const m of markup.matchAll(/\sset:html\s*=\s*\{/g)) found.push({ at: m.index + 1, kind: 'html', sink: 'set:html', source: braced(markup, m.index + m[0].length) });
    for (const m of markup.matchAll(/\s(href|src|action|formaction)\s*=\s*\{/gi)) found.push({ at: m.index + 1, kind: 'link', sink: m[1], source: braced(markup, m.index + m[0].length) });
  } else {
    for (const m of markup.matchAll(/\s(?::|v-bind:)(href|src|action|formaction)\s*=\s*"([^"]*)"/gi)) found.push({ at: m.index + 1, kind: 'link', sink: m[1], source: m[2] });
  }
  const breaks = [];
  for (let at = markup.indexOf('\n'); at >= 0; at = markup.indexOf('\n', at + 1)) breaks.push(at);
  /** 1 plus the number of line breaks before a position. */
  const lineAt = (at) => {
    let low = 0;
    let high = breaks.length;
    while (low < high) {
      const mid = (low + high) >> 1;
      if (breaks[mid] < at) low = mid + 1; else high = mid;
    }
    return low + 1;
  };
  for (const item of found) {
    if (item.source === null) continue;
    const expr = parseExpression(item.source);
    if (!expr || (item.kind === 'link' && fixedText(expr))) continue;
    // bounded, so a file of unclosed tags stays quick
    const open = markup.lastIndexOf('<', item.at);
    const close = markup.indexOf('>', item.at);
    const tag = open < 0 || close < 0 || close - open > 2000 ? '' : markup.slice(open, close + 1);
    add({
      kind: item.kind, sink: item.sink, expr, chain: [mod.program], component: 'template', template: true,
      line: lineAt(item.at), start: item.at,
      script: /^<script\b/i.test(tag),
      clickable: /^<(?:a|area|iframe|frame|embed|object)\b/i.test(tag) && /^(?:href|src)$/i.test(item.sink),
    });
  }
}

// ---------------------------------------------------------------- route parameters the page limits

const BAIL = /^(?:notFound|redirect|permanentRedirect)$/;
// calls that only convert a value: their result says nothing about whether the app knows it
const CONVERSION = /^(?:Number|parseInt|parseFloat|String|Boolean|isNaN|isFinite|encodeURIComponent|decodeURIComponent|test|match)$/;

const bails = (node) => {
  if (!node) return false;
  if (node.type === 'BlockStatement') return node.body.some(bails);
  const call = unwrap(node.type === 'ExpressionStatement' ? node.expression : node.type === 'ReturnStatement' ? node.argument : node);
  return call?.type === 'CallExpression' && BAIL.test(dottedName(call.callee) ?? '');
};

/** Does this test rest on looking the route parameter up: getPost(params.slug), POSTS[slug], SLUGS.includes(slug)? */
function looksUp(tracer, mod, expr, chain, names, depth = 0) {
  if (!expr || depth > 4) return false;
  const isParameter = (node, at) => {
    const url = tracer.evaluate(node, at, mod, tracer.state()).url;
    return !!url?.segment && (!names.length || !url.names?.length || url.names.some((n) => names.includes(n)));
  };
  const carries = (node, at) => {
    let found = false;
    walk(node, (n, ancestors) => {
      if (found) return false;
      const parent = ancestors[ancestors.length - 1];
      if (parent?.type === 'ObjectProperty' && parent.key === n && !parent.shorthand) return false;
      // params.other is judged as a whole: looking inside it would count the bare "params" as every parameter
      if (n.type === 'Identifier' || (isMember(n) && dottedName(n) !== null && !dottedName(n).includes('()'))) {
        found = isParameter(n, [...at, ...ancestors, n]);
        return false;
      }
      return true;
    });
    return found;
  };
  let found = false;
  walk(expr, (n, ancestors) => {
    if (found) return false;
    const at = [...chain, ...ancestors, n];
    if (isCallNode(n)) {
      const name = unwrap(n.callee);
      if (!CONVERSION.test((isMember(name) ? propOf(name) : name.name) ?? '')) found = n.arguments.some((a) => carries(a, at));
    } else if (isMember(n) && n.computed) found = carries(n.property, at);
    else if (n.type === 'BinaryExpression' && n.operator === 'in') found = carries(n.left, at);
    else if (n.type === 'Identifier') {
      const made = lookup(n.name, at);
      if (made?.kind === 'var' && made.decl.init) found = looksUp(tracer, mod, made.decl.init, made.chain, names, depth + 1);
    }
    return !found;
  });
  return found;
}

/** True when an earlier statement on the way to this point ends in notFound() or redirect() depending on such a lookup. */
function bailsBefore(tracer, mod, chain, names) {
  for (let i = 0; i < chain.length - 1; i += 1) {
    const body = chain[i].type === 'BlockStatement' ? chain[i].body : null;
    if (!body) continue;
    const at = chain.slice(0, i + 1);
    for (const earlier of body.slice(0, Math.max(0, body.indexOf(chain[i + 1])))) {
      if (earlier.type === 'IfStatement') {
        if ((bails(earlier.consequent) || bails(earlier.alternate)) && looksUp(tracer, mod, earlier.test, at, names)) return true;
      } else if (earlier.type === 'VariableDeclaration') {
        // const post = (await getPost(slug)) ?? notFound();
        for (const d of earlier.declarations) {
          const init = unwrap(d.init);
          if (init?.type === 'LogicalExpression' && bails(init.right) && looksUp(tracer, mod, init.left, at, names)) return true;
        }
      }
    }
  }
  return false;
}

/** True when only route values the app already knows can reach this sink. */
function limitedRoute(tracer, mod, chain, names) {
  const exported = (name) => mod.program.body.some((s) => s.type === 'ExportNamedDeclaration'
    && (s.declaration?.id?.name === name || s.declaration?.declarations?.some((d) => d.id.name === name) || s.specifiers?.some((x) => keyName(x.exported) === name)));
  const off = mod.program.body.some((s) => s.type === 'ExportNamedDeclaration'
    && s.declaration?.declarations?.some((d) => d.id.name === 'dynamicParams' && unwrap(d.init)?.value === false));
  if (off && exported('generateStaticParams')) return true;
  if (bailsBefore(tracer, mod, chain, names)) return true;
  // the page function in this file that renders the component, when every place that renders it has the guard
  const component = enclosing(chain);
  const renders = [];
  walk(mod.program, (n, ancestors) => {
    if (n.type === 'JSXOpeningElement' && n.name.name === component) renders.push([...ancestors, n]);
    return true;
  });
  return renders.length > 0 && renders.every((at) => bailsBefore(tracer, mod, at, names));
}

// ---------------------------------------------------------------- untrusted text shown as text

const SHOWN_TEXT = /textContent|innerText|react-markdown|\{\{|searchParams|SearchParams|useParams|location\.|useChat|useCompletion|bypassSecurityTrust|@angular\/|\.(?:bio|description|comment|body|content|message|text|title|name|note)\b/;
// ways of running text that are not in the sink list: a file holding one of these proves nothing by showing text elsewhere
const OTHER_SINKS = /DOMParser|srcdoc|createContextualFragment|\beval\s*\(|new Function|setHTML|rehype-raw|\.(?:append|prepend|after|before|replaceWith)\(\s*[$<`'"]/i;
const HARMLESS_ATTRIBUTE = /^(?:key|id|className|class|title|alt|aria-[a-z-]+|data-[a-z-]+)$/;

/** True when every use of `name` inside this function only shows it, tests it or labels something with it. */
function onlyShown(scope, name) {
  let ok = true;
  walk(scope, (n, ancestors) => {
    if (!ok) return false;
    if (n.type !== 'Identifier' || n.name !== name) return true;
    const parent = ancestors[ancestors.length - 1];
    if (!parent || (isMember(parent) && parent.property === n && !parent.computed) || (parent.type === 'VariableDeclarator' && parent.id === n) || isFunction(parent)) return true;
    const holder = ancestors[ancestors.length - 2];
    if ((parent.type === 'ObjectProperty' && (holder?.type === 'ObjectPattern' || (parent.key === n && !parent.shorthand))) || parent.type === 'ArrayPattern' || parent.type === 'AssignmentPattern') return true;
    for (let i = ancestors.length - 1; i >= 0 && ok; i -= 1) {
      const a = ancestors[i];
      if (a.type === 'JSXAttribute') {
        const tag = ancestors[i - 1]?.name?.name ?? '';
        const plain = isMember(parent) && /^(?:id|key|role|createdAt|updatedAt)$/.test(propOf(parent) ?? '');
        ok = plain || (/^[a-z]/.test(tag) && HARMLESS_ATTRIBUTE.test(a.name.name));
        break;
      }
      // the braces of an attribute are judged at the attribute, one step further out
      if ((a.type === 'JSXExpressionContainer' && ancestors[i - 1]?.type !== 'JSXAttribute') || isFunction(a)) break;
      // handed to a call, or stored somewhere else (a second name for it could be sent anywhere)
      if ((isCallNode(a) && a.arguments.includes(ancestors[i + 1] ?? n)) || a.type === 'AssignmentExpression' || a.type === 'VariableDeclarator') ok = false;
    }
    return true;
  });
  return ok;
}

/** [{ component, sink, line }] for each untrusted value a file shows as text rather than as HTML. */
function shownAsText(tracer, mod) {
  const out = [];
  const tainted = (expr, chain, locals) => {
    const v = settle(tracer.evaluate(expr, chain, mod, tracer.state({ locals })) ?? SAFE);
    return !!(v.url || v.stored || v.model);
  };
  const note = (expr, ancestors, node, sink) => {
    if (!tainted(expr, [...ancestors, node], new Map())) return;
    const root = rootOf(expr);
    const scope = ancestors.find(isFunction) ?? mod.program;
    if (root?.type === 'Identifier' && !onlyShown(scope, root.name)) return;
    out.push({ component: enclosing(ancestors), sink, line: lineOf(node) });
  };
  walk(mod.program, (node, ancestors) => {
    if (node.type === 'JSXExpressionContainer') {
      const element = ancestors[ancestors.length - 1];
      if ((element?.type === 'JSXElement' || element?.type === 'JSXFragment') && node.expression.type !== 'JSXEmptyExpression' && (isMember(node.expression) || node.expression.type === 'Identifier' || isCallNode(node.expression))) {
        note(node.expression, ancestors, node, 'dangerouslySetInnerHTML');
      }
    } else if (node.type === 'AssignmentExpression' && isMember(node.left) && /^(?:textContent|innerText)$/.test(propOf(node.left) ?? '')) {
      note(node.right, ancestors, node, 'innerHTML');
    } else if (node.type === 'AssignmentExpression' && isMember(node.left) && node.left.object.type === 'ThisExpression'
      && [...mod.imports.values()].some((i) => /^@angular\//.test(i.source))) {
      // Angular cleans a value bound in the template, so a value kept without bypassSecurityTrust is safe
      note(node.right, ancestors, node, 'bypassSecurityTrustHtml');
    }
    return true;
  });
  if (mod.markup !== undefined) {
    const vue = /\.vue$/i.test(mod.file);
    let locals = null;
    for (const m of mod.markup.matchAll(vue ? /\{\{([^{}]+)\}\}/g : /(?<![={$])\{(?![#:/@])([^{}]+)\}/g)) {
      const expr = parseExpression(m[1]);
      const name = expr && rootOf(expr)?.name;
      // the same value bound to an attribute, or used by the script, may have been moved rather than made safe
      const bound = name && new RegExp(`\\s(?!(?::|v-bind:)?key\\b)[^\\s=<>"'{}]+=(?:"[^"]*\\b${name}\\b[^"]*"|\\{[^}]*\\b${name}\\b)|<[A-Za-z][^<>]*\\{(?:\\.\\.\\.)?${name}\\}`).test(mod.markup);
      if (expr && !bound && (!name || onlyShown(mod.program, name)) && tainted(expr, [mod.program], (locals ??= mod.loops(tracer.state())))) out.push({ component: 'template', sink: vue ? 'v-html' : '{@html}', line: 1 });
    }
  }
  return out;
}

// ---------------------------------------------------------------- judging

/** Folds the in-between forms a value can take into the four answers a sink needs. */
function settle(v) {
  const out = {};
  for (const k of ['url', 'stored', 'db', 'model', 'unknown', 'json', 'script']) if (v[k]) out[k] = v[k];
  if (v.hook) out.model = 'an AI chat or completion hook';
  if (v.bag) out.url ??= { from: v.bag, ctrl: true };
  if (v.msgEvent) out.url ??= { from: 'a message sent by another window', ctrl: true };
  if (v.request) out.url ??= { from: 'the incoming request', ctrl: true };
  if (v.router) out.url ??= { from: 'the address bar', ctrl: true };
  if (out.url?.segment && (v.bag || v.msgEvent || v.request || v.router)) out.url = { ...out.url, segment: false };
  if (v.props) out.unknown ??= { why: 'the properties handed to this component', via: {} };
  if (v.record === 'text' && !out.stored) out.stored = 'text fetched from a server';
  else if (v.record && !out.model && !out.stored && !out.url) out.unknown ??= { why: `a whole ${v.record === 'db' ? 'database record' : 'server response'}`, via: {} };
  return out;
}

function judge(tracer, mod, raw, locals, aiFile, aiProject) {
  const link = raw.kind === 'link';
  const st = tracer.state({ url: link, locals });
  const traced = raw.expr ? tracer.evaluate(raw.expr, raw.chain, mod, st) ?? SAFE : SAFE;
  // a value handed straight to an HTML sink is element content; escaping does nothing for a link
  const value = settle(link ? traced : landed(traced, 'text'));
  if (link) {
    const url = value.url?.ctrl ? value.url : null;
    const model = raw.clickable ? value.model : null;
    return { value: { url, model }, owner: model && aiProject ? 'ai' : model || url ? 'unsafe' : 'both', verdict: model || url ? 'bad' : 'safe' };
  }
  // a route parameter the page checks first: VSG cannot tell whether a value the app knows could hold markup
  if (value.url?.segment && limitedRoute(tracer, mod, raw.chain, value.url.names ?? [])) {
    delete value.url;
    value.limitedRoute = true;
    value.unknown = { why: 'a route parameter', via: { url: true } };
  }
  const { url, stored, model, unknown } = value;
  const verdict = url || model || stored ? 'bad' : unknown ? 'unsure' : 'safe';
  let owner = 'both';
  // with no AI library VSG recognises, what a chat hook holds is still text somebody else chose
  if (model) owner = aiProject ? 'ai' : 'unsafe';
  else if (url || stored) owner = 'unsafe';
  // an untraced value in an AI chat file is this check's concern, unless VSG knows it came from a user or the address bar
  else if (unknown) owner = aiProject && (unknown.via?.model || (aiFile && !unknown.via?.url && !unknown.via?.stored)) ? 'ai' : 'unsafe';
  return { value, owner, verdict };
}

const cache = new WeakMap();

/**
 * { sinks, problems }. Each sink: { file, line, component, sink, kind, subject, value: {url, stored, model, unknown}, owner, verdict }.
 * owner is 'unsafe', 'ai' or 'both' (a safe sink, which either check may list as examined).
 */
/** A test or browser harness under scripts/: run by hand or by tests, never served to a visitor. */
const HARNESS = /(^|\/)scripts\/(?:[^/]*\/)*[^/]*(?:test|fixture|harness|e2e|smoke)[^/]*(?:\/|\.)/i;

export function collectSinks(ctx) {
  const at = ctx.reads ?? ctx;
  if (cache.has(at)) return cache.get(at);
  const aiProject = usesAi(ctx);
  const tracer = createTracer(ctx, { aiProject, ...ctx.traceLimits });
  const project = projectFor(ctx);
  const sinks = [];
  const failed = tracer.failed;
  const writers = new Map(); // field -> where the app writes it, or null
  let unfinished = [];
  const all = projectFiles(ctx).filter((f) => isJudged(f) && !HARNESS.test(f)).sort();
  const harnesses = projectFiles(ctx).filter((f) => SOURCE.test(f) && HARNESS.test(f) && isJudged(f)).length;
  const skipped = projectFiles(ctx).filter((f) => SOURCE.test(f) && isThirdParty(f)).length;

  for (const [index, file] of all.entries()) {
    let text;
    try {
      text = project.text(file);
    } catch (e) {
      if (!(e instanceof BudgetExceeded)) throw e;
      unfinished = all.slice(index);
      break;
    }
    if (text === null) { failed.add(file); continue; }
    // a Pug template is not read, so one that can write raw HTML counts as not understood
    if (/<template\b[^>]*\blang=["']pug["']/i.test(text) && /v-html|!=|!\{/.test(text)) failed.add(file);
    const wanted = HTML_TEXT.test(text) || (LINK_SINK_TEXT.test(text) && (ADDRESS_TEXT.test(text) || MODEL_TEXT.test(text)));
    if (!wanted && !SHOWN_TEXT.test(text)) continue;
    try {
      const mod = tracer.load(file);
      if (!mod) { failed.add(file); continue; }
      const found = [];
      const add = (raw) => found.push({ line: raw.line ?? lineOf(raw.node), start: raw.start ?? raw.node.start, ...raw });
      codeSinks(tracer, mod, add);
      if (MARKUP_FILE.test(file)) markupSinks(mod, add);
      found.sort((a, b) => a.line - b.line || a.start - b.start);
      const seen = new Map();
      const aiFile = AI_HOOK_TEXT.test(text);
      let loops = null;
      for (const raw of found) {
        const base = `sink:${file}#${cleanLine(raw.component)}:${raw.sink}`;
        const n = (seen.get(base) ?? 0) + 1;
        seen.set(base, n);
        const locals = raw.template ? (loops ??= mod.loops(tracer.state())) : new Map();
        const judged = judge(tracer, mod, raw, locals, aiFile, aiProject);
        // stored text blocks only when VSG can also see the app writing that text without cleaning it
        if (raw.kind !== 'link' && judged.verdict === 'bad' && judged.value.stored && !judged.value.url && !judged.value.model) {
          const fields = (judged.value.db ?? []).map((field) => field.toLowerCase());
          const wanted = new Set(fields.filter((field) => !writers.has(field)));
          if (wanted.size) {
            const found = findWriters(tracer, project, all, wanted);
            for (const field of wanted) writers.set(field, found.get(field) ?? null);
          }
          const written = fields.map((field) => writers.get(field)).find(Boolean);
          if (written) judged.written = written;
        }
        sinks.push({ file, line: raw.line, component: cleanLine(raw.component), sink: raw.sink, kind: raw.kind, script: !!(raw.script || judged.value.script), subject: n > 1 ? `${base}:${n}` : base, ...judged });
      }
      // Places that show untrusted text as text. They are what proves that a raw HTML sink was replaced by the safe form.
      if (!found.some((raw) => raw.kind !== 'link') && !OTHER_SINKS.test(text)) {
        for (const shown of shownAsText(tracer, mod)) {
          const id = `sink:${file}#${cleanLine(shown.component)}:${shown.sink}`;
          if (!seen.has(id)) sinks.push({ file, line: shown.line, component: cleanLine(shown.component), sink: shown.sink, kind: 'text', subject: id, value: {}, owner: 'both', verdict: 'safe' });
          seen.set(id, 1);
        }
      }
    } catch (e) {
      if (e instanceof BudgetExceeded) {
        unfinished = all.slice(index);
        break;
      }
      failed.add(file);
    }
  }

  const listed = (files) => [...files].sort().map(cleanLine).join(', ');
  const problems = failed.size ? [`could not read or understand ${listed(failed)}`] : [];
  if (tracer.gaveUp.files.size) problems.push(`stopped following some values after too many steps in ${listed(tracer.gaveUp.files)}`);
  if (unfinished.length) {
    leftUnfinished(unfinished);
    problems.push(`ran out of time and did not finish ${unfinished.length} file${unfinished.length === 1 ? '' : 's'}: ${listed(unfinished.slice(0, 10))}${unfinished.length > 10 ? `, and ${unfinished.length - 10} more` : ''}`);
  }
  const result = { sinks, problems, skipped, harnesses };
  cache.set(at, result);
  return result;
}

/** The check result both checks share: findings from `report`, and every sink this check is responsible for as a subject. */
export function resultFor(ctx, me, report) {
  const { sinks, problems, skipped, harnesses } = collectSinks(ctx);
  const findings = [];
  const subjects = [];
  for (const sink of sinks) {
    if (sink.owner !== me && sink.owner !== 'both') continue;
    const finding = sink.owner === me && sink.verdict !== 'safe' ? report(sink) : null;
    if (finding) findings.push(finding);
    subjects.push({ id: sink.subject, file: sink.file, state: !finding ? 'safe' : finding.unverified ? 'unverified' : 'vulnerable' });
  }
  const set = [[skipped, 'minified, vendored or Storybook file'], [harnesses, 'test script']].filter(([count]) => count).map(([count, what]) => `${count} ${what}${count === 1 ? '' : 's'}`);
  const left = set.length ? `not judged: ${set.join(' and ')}` : '';
  return { status: 'ran', degraded: problems.length > 0, reason: problems.length ? `degraded: ${[...problems, left].filter(Boolean).join('; ')}` : left, findings, subjects, evidence: {} };
}
