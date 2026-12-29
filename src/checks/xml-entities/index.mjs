// xml-entities: XML parsed with external entities switched on (docs/checks/xml-entities.md).
// Reads source text and syntax trees only. Nothing from the scanned project is imported or run.
import { dottedName, isFunction, lineOf, unwrap, walk } from '../_lib/js-ast.mjs';
import { keyName, projectFor } from '../_lib/resolve.mjs';
import { projectFiles } from '../_lib/source.mjs';
import { codeFiles, enclosingName, numberSubjects, safeText, skippedCode, usesLibrary } from '../nosql-where/common.mjs';
import { pathPattern, trustOf, writersOf, writtenAs } from './files.mjs';
import { allowListed, CONST, FILE, isCall, isMember, lookup, originOf, REQUEST, scopesOf, textOf, UNKNOWN, worst } from './trace.mjs';

export const id = 'xml-entities';
export const title = 'XML from outside cannot make the parser read files or call addresses';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'xml-external-entities';
const UNVERIFIED = 'xml-entities-unverified';
// libxslt is named by rule 4 of the spec, so a project that uses it is in scope too.
const LIBRARIES = ['libxmljs', 'libxmljs2', 'xmldom', '@xmldom/xmldom', 'xml2js', 'fast-xml-parser', 'sax', 'node-expat', 'xpath', 'xslt-processor', 'saxon-js', 'libxslt'];

export function applies(ctx) {
  return usesLibrary(ctx, LIBRARIES) ? true : { applies: false, reason: 'no JavaScript or TypeScript XML or XSLT library that VSG knows is used (Python and other languages are not checked)' };
}

const RELEVANT = /libxmljs|libxslt|xmldom|xml2js|fast-xml-parser|['"](?:npm:)?sax['"]|node-expat|xslt-processor|saxon-js/;
const LIBXML_PARSE = new Set(['parseXml', 'parseXmlString', 'parseXmlAsync', 'fromXml', 'fromXmlAsync', 'fromXmlString']);
// Options that make libxml2 load or substitute what a document's DTD (its own rule section) names.
// replaceEntities is the newer name of the noent flag.
const DANGEROUS = ['noent', 'replaceEntities', 'dtdload', 'dtdvalid'];
// Options VSG is not certain about: reported as "could not verify" when switched on.
const DOUBTFUL = ['dtdattr', 'huge'];
const PROCESSORS = new Set(['valueProcessors', 'tagNameProcessors', 'attrNameProcessors', 'attrValueProcessors', 'tagValueProcessor', 'attributeValueProcessor', 'updateTag', 'validator']);
const ENTITY_EVENTS = new Set(['doctype', 'entitydecl', 'externalentityref', 'unparsedentity', 'sgmldeclaration']);
const LOADER = /^(?:fetch|got|axios|request|(?:[\w]+\.)*(?:readFile|readFileSync|createReadStream|openSync)|axios\.\w+|https?\.(?:get|request)|got\.\w+)$/;
const LIMIT_KEY = /^max\w*(?:Expansion|Entity|Expanded|Depth)\w*$/i;

// ---------------------------------------------------------------- which names in a file mean which library

/** Map local name -> { lib, member } for imports, requires and dynamic imports of the XML libraries. */
function libraryNames(program) {
  const out = new Map();
  const libOf = (source) => {
    const s = String(source).replace(/^(?:npm:|https:\/\/esm\.sh\/)/, '').replace(/@\d[\w.^~-]*$/, '');
    return LIBRARIES.find((l) => s === l || s.startsWith(`${l}/`)) ?? null;
  };
  const from = (node) => {
    let n = unwrap(node);
    let member = null;
    if (isMember(n)) { member = n.property.name; n = unwrap(n.object); }
    if (n?.type === 'ImportExpression') return { lib: libOf(n.source?.value), member };
    const source = isCall(n) && (n.callee.type === 'Import' || n.callee.name === 'require') ? n.arguments[0]?.value : null;
    return source ? { lib: libOf(source), member } : null;
  };
  // Another name for something already known: const parse = libxmljs.parseXml, this.parser = libxmljs, parseXml.bind(libxmljs).
  const aliasOf = (node) => {
    let n = unwrap(node);
    if (isCall(n) && isMember(unwrap(n.callee)) && unwrap(n.callee).property.name === 'bind') n = unwrap(unwrap(n.callee).object);
    const whole = textOf(n);
    if (whole && out.has(whole)) return out.get(whole);
    if (!isMember(n)) return null;
    const holder = out.get(textOf(n.object) ?? '');
    return holder && !holder.member ? { lib: holder.lib, member: n.property.name ?? n.property.value } : null;
  };
  const aliases = [];
  walk(program, (node) => {
    if (node.type === 'VariableDeclarator' && node.init) aliases.push([node.id, node.init]);
    else if (node.type === 'AssignmentExpression' && node.operator === '=') aliases.push([node.left, node.right]);
    else if ((node.type === 'ClassProperty' || node.type === 'PropertyDefinition') && node.value && node.key.name) aliases.push([{ this: node.key.name }, node.value]);
    if (node.type === 'TSImportEqualsDeclaration') {
      const lib = libOf(node.moduleReference.expression?.value ?? '');
      if (lib) out.set(node.id.name, { lib, member: null });
    } else if (node.type === 'ImportDeclaration' && node.importKind !== 'type') {
      const lib = libOf(node.source.value);
      if (lib) for (const s of node.specifiers) out.set(s.local.name, { lib, member: s.type === 'ImportSpecifier' && keyName(s.imported) !== 'default' ? keyName(s.imported) : null });
    } else if (node.type === 'VariableDeclarator' && node.init) {
      const hit = from(node.init);
      if (hit?.lib) {
        if (node.id.type === 'Identifier') out.set(node.id.name, hit);
        else if (node.id.type === 'ObjectPattern') for (const p of node.id.properties) if (p.value?.type === 'Identifier') out.set(p.value.name, { lib: hit.lib, member: String(keyName(p.key)) });
      }
    }
    return true;
  });
  for (let pass = 0; pass < 3; pass += 1) {
    for (const [target, value] of aliases) {
      const hit = aliasOf(value);
      if (!hit) continue;
      const name = target.this ? `this.${target.this}` : target.type === 'ThisExpression' ? null : isMember(target) && target.object.type === 'ThisExpression' ? `this.${target.property.name}` : textOf(target);
      if (name && !out.has(name)) out.set(name, hit);
      if (target.type === 'ObjectPattern' && !hit.member) {
        for (const p of target.properties) if (p.value?.type === 'Identifier' && !out.has(p.value.name)) out.set(p.value.name, { lib: hit.lib, member: String(keyName(p.key)) });
      }
    }
  }
  return { names: out, from };
}

/** { lib, fn } for a call or `new`: which library function it is. */
function libraryCall(node, table) {
  const callee = unwrap(node.callee);
  if (callee?.type === 'Identifier') {
    const hit = table.names.get(callee.name);
    return hit ? { lib: hit.lib, fn: hit.member ?? callee.name } : null;
  }
  if (!isMember(callee)) return null;
  const fn = callee.property.name ?? callee.property.value;
  const direct = table.from(callee.object) ?? table.from(callee);
  if (direct?.lib) return { lib: direct.lib, fn };
  let root = unwrap(callee.object);
  while (root) {
    const hit = table.names.get(textOf(root) ?? '');
    if (hit) return { lib: hit.lib, fn };
    root = isMember(root) ? unwrap(root.object) : null;
  }
  return null;
}

// ---------------------------------------------------------------- option objects

/** The object literals and unreadable parts an options expression is made of: [{ key, value, chain } | { unreadable: true }]. */
function optionEntries(node, chain, context, depth = 0) {
  let n = unwrap(node);
  if (isCall(n) && dottedName(n.callee) === 'Object.freeze') n = unwrap(n.arguments[0]);
  if (!n || n.type === 'NullLiteral' || (n.type === 'Identifier' && n.name === 'undefined')) return [];
  if (n.type === 'ObjectExpression') {
    const out = [];
    for (const p of n.properties) {
      if (p.type === 'SpreadElement') out.push(...optionEntries(p.argument, chain, context, depth + 1));
      else if (p.computed && p.key.type !== 'StringLiteral') out.push({ unreadable: true });
      else out.push({ key: String(keyName(p.key)), value: p.type === 'ObjectMethod' ? p : p.value, chain });
    }
    return out;
  }
  if (n.type === 'ConditionalExpression') return [...optionEntries(n.consequent, chain, context, depth + 1), ...optionEntries(n.alternate, chain, context, depth + 1).map((e) => ({ ...e, maybe: true }))];
  if (n.type === 'Identifier' && depth < 4) {
    const found = lookup(context.scopes, chain, n.name);
    if (found && !found.entry.param && found.entry.values.length) {
      const out = found.entry.values.flatMap((v) => optionEntries(v, found.chain, context, depth + 1));
      for (const p of found.entry.props) out.push(p.key ? { key: p.key, value: p.value, chain: found.chain } : { unreadable: true });
      // Object.assign(options, ...) adds switches VSG does not read.
      if (found.entry.changes.some((c) => c.merge)) out.push({ unreadable: true });
      return out;
    }
  }
  return [{ unreadable: true }];
}

/** 'on', 'off' or 'unknown' for the value given to a switch. */
function switchState(node, chain, context, depth = 0) {
  const n = unwrap(node);
  if (!n) return 'unknown';
  if (n.type === 'BooleanLiteral') return n.value ? 'on' : 'off';
  if (n.type === 'NumericLiteral') return n.value ? 'on' : 'off';
  if (n.type === 'NullLiteral' || (n.type === 'Identifier' && n.name === 'undefined')) return 'off';
  if (n.type === 'UnaryExpression' && n.operator === '!') {
    const inner = switchState(n.argument, chain, context, depth + 1);
    return inner === 'on' ? 'off' : inner === 'off' ? 'on' : 'unknown';
  }
  if (n.type === 'Identifier' && depth < 4) {
    const found = lookup(context.scopes, chain, n.name);
    if (found && !found.entry.param && found.entry.values.length === 1) return switchState(found.entry.values[0], found.chain, context, depth + 1);
  }
  return 'unknown';
}

/** The final state of each switch: later entries win, an unreadable part leaves every switch not set explicitly after it unknown. */
function switches(entries) {
  const state = new Map();
  let blur = false;
  for (const e of entries) {
    if (e.unreadable) { blur = true; for (const k of ['noent', 'dtdload', 'dtdvalid']) if (state.get(k)?.s !== 'on') state.set(k, { s: 'unknown' }); continue; }
    const old = state.get(e.key);
    state.set(e.key, { s: null, value: e.value, chain: e.chain, maybe: e.maybe, keepOn: e.maybe && old });
  }
  return { state, blur };
}

// ---------------------------------------------------------------- functions that load what a document names

/** The function an expression stands for, in this file or imported from the project: { fn } | { opaque: true } | null. */
function functionFor(node, chain, context) {
  const n = unwrap(node);
  if (!n) return null;
  if (isFunction(n)) return { fn: n };
  if (isMember(n)) {
    // loaders.resolve from another file of the project cannot be read here.
    const imp = context.module.imports.get(textOf(n)?.split('.')[0] ?? '');
    return imp && context.project.resolve(context.file, imp.source).file ? { opaque: true } : null;
  }
  if (n.type !== 'Identifier') return null;
  const found = lookup(context.scopes, chain, n.name);
  if (found) { const fn = found.entry.values.map(unwrap).find(isFunction); if (fn) return { fn }; }
  if (context.declared.has(n.name)) return { fn: context.declared.get(n.name) };
  const imp = context.module.imports.get(n.name);
  if (imp) {
    const hit = context.project.imported(context.file, imp.source, imp.imported);
    const value = hit.type === 'binding' ? unwrap(hit.binding.node) : null;
    if (value && isFunction(value)) return { fn: value };
    if (hit.type !== 'package') return { opaque: true };
  }
  return null;
}

const fixedText = (n) => n.type === 'StringLiteral' || (n.type === 'TemplateLiteral' && !n.expressions.length) || (n.type === 'Identifier' && /^[A-Z0-9_]+$/.test(n.name));

/** 'named' when a function loads something taken from its own arguments, 'other' when it loads something not constant, else null. */
function loads(fn, context) {
  const derived = new Set(fn.params.flatMap((p) => {
    const names = [];
    walk(p, (n) => { if (n.type === 'Identifier') names.push(n.name); return true; });
    return names;
  }));
  const uses = (node) => {
    let hit = false;
    walk(node, (n) => { if (n.type === 'Identifier' && derived.has(n.name)) hit = true; return !hit; });
    return hit;
  };
  const declared = [];
  walk(fn.body, (n) => {
    if (n.type === 'VariableDeclarator' && n.init) declared.push([n.id, n.init]);
    else if (n.type === 'AssignmentExpression') declared.push([n.left, n.right]);
    return true;
  });
  for (let pass = 0; pass < 3; pass += 1) {
    for (const [target, value] of declared) if (uses(value)) walk(target, (n) => { if (n.type === 'Identifier') derived.add(n.name); return true; });
  }
  let result = null;
  walk(fn.body, (n) => {
    if (!isCall(n) || !LOADER.test(dottedName(n.callee) ?? '') || !n.arguments.length) return true;
    const arg = unwrap(n.arguments[0]);
    const text = textOf(arg);
    // A location first checked against a fixed list is not chosen by the document.
    if (text && context.listed.some((g) => g.text === text && arg.start >= g.from && arg.start < g.to)) return true;
    if (uses(arg)) result = { how: 'named', line: lineOf(n) };
    else if (!result && !fixedText(arg)) result = { how: 'other', line: lineOf(n) };
    return true;
  });
  return result;
}

const mentionsEntities = (fn) => {
  let found = false;
  walk(fn, (n) => {
    const text = n.type === 'Identifier' ? n.name : n.type === 'StringLiteral' ? n.value : n.type === 'RegExpLiteral' ? n.pattern : n.type === 'TemplateElement' ? n.value.raw : '';
    if (/SYSTEM|ENTITY|[Ee]ntit|systemId|[Dd]octype|DOCTYPE/.test(text)) found = true;
    return !found;
  });
  return found;
};

// ---------------------------------------------------------------- judging one parser call

const bad = (why, detail) => ({ level: 'bad', why, detail });
const maybe = (why, detail) => ({ level: 'maybe', why, detail });

// The names of the flags that load or substitute what a DTD names, for the `flags` list of newer libxmljs versions.
const FLAG_NAMES = /XML_PARSE_(?:NOENT|DTDLOAD|DTDVALID|DTDATTR|HUGE|XINCLUDE)\b/;

/** True when a `flags` option may switch on any of the dangerous flags. */
function riskyFlags(entry, context) {
  const list = unwrap(entry.value);
  if (list?.type !== 'ArrayExpression') return true;
  return list.elements.some((e) => {
    const name = e && (dottedName(e) ?? (e.type === 'StringLiteral' ? e.value : null));
    return !name || !/XML_PARSE_/.test(name) || FLAG_NAMES.test(name);
  });
}

/** libxmljs: what the options of one parse call switch on. */
function judgeLibxml(node, chain, context) {
  const [input, options] = node.arguments;
  if (node.arguments.some((x) => x.type === 'SpreadElement')) return [maybe('options', 'the arguments of the call')];
  if (!options) return [];
  const origin = originOf(input, chain, context);
  if (origin === CONST) return [];
  const { state } = switches(optionEntries(options, chain, context));
  const on = [];
  const unsure = [];
  let fixedSomewhere = false;
  for (const key of [...DANGEROUS, ...DOUBTFUL]) {
    const e = state.get(key);
    if (!e) continue;
    const s = e.s ?? switchState(e.value, e.chain, context);
    if (s === 'on') (DANGEROUS.includes(key) && !e.maybe ? on : unsure).push(key);
    else if (s === 'unknown') { unsure.push(key); fixedSomewhere ||= e.s === undefined || e.s === null; }
  }
  // A file VSG cannot vouch for is neither a constant nor known to come from a visitor.
  if (on.length) return [origin === FILE ? maybe('file', on.join(', ')) : bad('libxml', on.join(', '))];
  const flags = state.get('flags');
  if (flags && riskyFlags(flags, context)) return [maybe('flags')];
  if (!unsure.length) return [];
  if (unsure.some((k) => DOUBTFUL.includes(k))) return [maybe('doubtful', unsure.join(', '))];
  return [maybe(fixedSomewhere ? 'value' : 'options', unsure.join(', '))];
}

/** xml2js, fast-xml-parser and sax: processors that load what a document names, and expansion limits lifted. */
function judgeProcessors(optionNode, chain, context) {
  const out = [];
  if (!optionNode) return out;
  // Options written in another file of the project may hold a processor VSG does not see.
  const whole = unwrap(optionNode);
  const imp = whole?.type === 'Identifier' ? context.module.imports.get(whole.name) : null;
  if (imp && context.project.resolve(context.file, imp.source).file) out.push(maybe('processorunread', 'the options'));
  for (const e of optionEntries(optionNode, chain, context)) {
    if (e.unreadable) continue;
    if (e.key === 'processEntities') {
      for (const inner of optionEntries(e.value, e.chain, context)) {
        const v = unwrap(inner.value);
        const huge = v && ((v.type === 'Identifier' && v.name === 'Infinity') || (v.type === 'NumericLiteral' && v.value > 1e6) || /MAX_SAFE_INTEGER|MAX_VALUE/.test(dottedName(v) ?? ''));
        if (inner.key && LIMIT_KEY.test(inner.key) && huge) out.push(maybe('limits', inner.key));
      }
      continue;
    }
    if (!PROCESSORS.has(e.key)) continue;
    const list = unwrap(e.value)?.type === 'ArrayExpression' ? unwrap(e.value).elements : [e.value];
    for (const item of list) {
      const found = functionFor(item, e.chain, context);
      if (found?.opaque) out.push(maybe('processorunread', e.key));
      const load = found?.fn ? loads(found.fn, context) : null;
      if (load?.how === 'named') out.push(mentionsEntities(found.fn) ? bad('processor', e.key) : maybe('loadsvalue', e.key));
    }
  }
  return out;
}

/** sax and node-expat: handlers of entity events attached to the parser made by `node`. */
function judgeHandlers(node, chain, context) {
  const names = context.parserNames.get(node) ?? [];
  const out = [];
  for (const h of context.handlers) {
    if (h.on !== node && !(h.name && names.includes(h.name) && h.chain.includes(chain.at(-1)))) continue;
    const found = functionFor(h.fn, h.chain, context);
    if (found?.opaque) out.push(maybe('handler', h.event));
    const load = found?.fn ? loads(found.fn, context) : null;
    if (load) out.push(load.how === 'named' ? bad('entity', `${h.event} handler on line ${load.line}`) : maybe('entityload', `${h.event} handler on line ${load.line}`));
  }
  // A parser handed to another function of the project may get its handlers there.
  if (names.some((name) => context.handedOn.has(name))) out.push(maybe('handler', 'entity'));
  return out;
}

/** A stylesheet given as text (or a parsed document). */
function judgeStylesheet(expressions, chain, context) {
  const origins = expressions.map((e) => (e === null ? UNKNOWN : originOf(e, chain, context)));
  const origin = worst(origins);
  if (origin === REQUEST) return [bad('stylesheet')];
  return origin === CONST ? [] : [maybe('stylesheetunknown')];
}

/** A stylesheet given as a file name. The name must be fixed by the app, and the app must not write visitor data there. */
function stylesheetAt(node, chain, context) {
  const origin = originOf(node, chain, context);
  if (origin === REQUEST) return REQUEST;
  return worst([origin, writtenAs(context.writers, pathPattern(node, chain, context), context.file) ?? CONST]);
}

/** { name, issues } for a call that is a parser or transform call, else null. */
function judgeCall(node, chain, context) {
  const callee = unwrap(node.callee);
  const method = isMember(callee) ? callee.property.name : null;
  // parser.parseFromString / processor.xsltProcess are methods of objects, so they are recognised by name in files that import the library.
  if (method === 'parseFromString' && (context.libs.has('xmldom') || context.libs.has('@xmldom/xmldom'))) {
    const old = context.libs.has('xmldom') && originOf(node.arguments[0], chain, context) !== CONST;
    return { name: 'parseFromString', issues: old ? [maybe('xmldom')] : [] };
  }
  if (method === 'xsltProcess' && context.libs.has('xslt-processor')) return { name: 'xsltProcess', issues: judgeStylesheet([node.arguments[1] ?? null], chain, context) };

  const call = libraryCall(node, context.table);
  if (!call) return null;
  const { lib, fn } = call;
  if ((lib === 'libxmljs' || lib === 'libxmljs2') && LIBXML_PARSE.has(fn)) return { name: fn, issues: judgeLibxml(node, chain, context) };
  if (lib === 'xml2js' && ['parseString', 'parseStringPromise', 'Parser'].includes(fn)) {
    const options = fn === 'Parser' ? node.arguments[0] : unwrap(node.arguments[1]) && !isFunction(unwrap(node.arguments[1])) ? node.arguments[1] : null;
    return { name: fn, issues: judgeProcessors(options, chain, context) };
  }
  if (lib === 'fast-xml-parser' && fn === 'XMLParser') return { name: fn, issues: judgeProcessors(node.arguments[0], chain, context) };
  if (lib === 'sax' && ['parser', 'createStream', 'SAXParser', 'SAXStream'].includes(fn)) return { name: fn, issues: judgeHandlers(node, chain, context) };
  if (lib === 'node-expat' && ['Parser', 'createParser'].includes(fn)) return { name: fn, issues: judgeHandlers(node, chain, context) };
  if (lib === 'xslt-processor' && fn === 'xsltProcess') return { name: fn, issues: judgeStylesheet([node.arguments[1] ?? null], chain, context) };
  if (lib === 'libxslt' && fn === 'parse') return { name: 'parse', issues: judgeStylesheet([node.arguments[0] ?? null], chain, context) };
  // parse and parseFile are one subject: moving from a text to a fixed file is the repair VSG recommends.
  if (lib === 'libxslt' && fn === 'parseFile') {
    const origin = node.arguments[0] ? stylesheetAt(node.arguments[0], chain, context) : UNKNOWN;
    return { name: 'parse', issues: origin === REQUEST ? [bad('stylesheet')] : origin === CONST ? [] : [maybe('stylesheetunknown')] };
  }
  if (lib === 'saxon-js' && fn === 'transform') {
    const entries = optionEntries(node.arguments[0], chain, context);
    const sheets = entries.filter((e) => /^stylesheet(?:Text|Location|FileName|Internal|Node)$/.test(e.key ?? ''));
    const origins = sheets.map((e) => (/(?:Location|FileName)$/.test(e.key) ? stylesheetAt(e.value, e.chain, context) : originOf(e.value, e.chain, context)));
    if (origins.includes(REQUEST)) return { name: fn, issues: [bad('stylesheet')] };
    // The whole options object comes from the request.
    if (entries.some((e) => e.unreadable) && node.arguments[0] && originOf(node.arguments[0], chain, context) === REQUEST) return { name: fn, issues: [bad('stylesheet')] };
    return { name: fn, issues: origins.some((o) => o !== CONST) || entries.some((e) => e.unreadable) ? [maybe('stylesheetunknown')] : [] };
  }
  return null;
}

// ---------------------------------------------------------------- one file

/** Every parser call of a file: [{ node, name, fn, issues }], or null when the file cannot be parsed. */
function analyzeFile(project, file, shared) {
  const module = project.load(file);
  if (!module) return null;
  const table = libraryNames(module.program);
  if (!table.names.size && !/(?:require|import)\s*\(/.test(project.text(file))) return [];
  const { scopes } = scopesOf(module.program, module.useServer);
  const declared = new Map();
  const handlers = [];
  const parserNames = new Map();
  const calls = [];
  const libs = new Set([...table.names.values()].map((v) => v.lib));
  walk(module.program, (node, ancestors) => {
    const chain = () => [module.program, ...ancestors.filter(isFunction)];
    if (node.type === 'FunctionDeclaration' && node.id) declared.set(node.id.name, node);
    if (isCall(node) || node.type === 'NewExpression') {
      const lib = isCall(node) ? table.from(node) : null;
      if (lib?.lib) libs.add(lib.lib);
      calls.push({ node, chain: chain(), fn: enclosingName(ancestors) });
      const callee = unwrap(node.callee);
      // parser.on('entityDecl', handler), also chained on the call that made the parser
      if (isMember(callee) && ['on', 'once', 'addListener'].includes(callee.property.name) && ENTITY_EVENTS.has(String(node.arguments[0]?.value ?? '').toLowerCase())) {
        let target = unwrap(callee.object);
        while (isCall(target) && isMember(unwrap(target.callee))) {
          if (!['on', 'once', 'addListener'].includes(unwrap(target.callee).property.name)) break;
          target = unwrap(unwrap(target.callee).object);
        }
        handlers.push({ name: dottedName(target), on: isCall(target) || target?.type === 'NewExpression' ? target : null, event: node.arguments[0].value, fn: node.arguments[1], chain: chain() });
      }
    } else if (node.type === 'AssignmentExpression' && isMember(node.left)) {
      const event = String(node.left.property.name ?? node.left.property.value ?? '');
      if (event.startsWith('on') && ENTITY_EVENTS.has(event.slice(2).toLowerCase())) handlers.push({ name: dottedName(node.left.object), on: null, event, fn: node.right, chain: chain() });
    }
    const value = node.type === 'VariableDeclarator' ? node.init : node.type === 'AssignmentExpression' ? node.right : null;
    if (value) {
      let made = unwrap(value);
      while (isCall(made) && isMember(unwrap(made.callee)) && ['on', 'once'].includes(unwrap(made.callee).property.name)) made = unwrap(unwrap(made.callee).object);
      const name = dottedName(node.id ?? node.left);
      if (made && name && (isCall(made) || made.type === 'NewExpression')) parserNames.set(made, [...(parserNames.get(made) ?? []), name]);
    }
    return true;
  });
  // Parser objects passed on to a function of the project.
  const handedOn = new Set();
  for (const { node } of calls) {
    const callee = unwrap(node.callee);
    if (callee?.type !== 'Identifier' || !(declared.has(callee.name) || context_local(callee.name))) continue;
    for (const arg of node.arguments) if (textOf(arg)) handedOn.add(textOf(arg));
  }
  function context_local(name) {
    const imp = module.imports.get(name);
    return Boolean(imp && project.resolve(file, imp.source).file);
  }
  const importedOrigin = (name) => {
    const imp = module.imports.get(name);
    if (!imp) return null;
    if (/\.(?:xml|xsl|xslt|svg|txt|json)(?:\?\w+)?$/.test(imp.source)) return CONST;
    const hit = project.imported(file, imp.source, imp.imported);
    const value = hit.type === 'binding' ? unwrap(hit.binding.node) : null;
    return value && (value.type === 'StringLiteral' || (value.type === 'TemplateLiteral' && !value.expressions.length)) ? CONST : null;
  };
  const context = { file, project, module, table, libs, scopes, declared, handlers, parserNames, handedOn, imported: importedOrigin, writers: shared.writers, listed: allowListed(module.program, scopes) };
  context.fileTrust = (node, chain) => trustOf(shared.writers, shared.files, pathPattern(node, chain, context), file);
  const out = [];
  for (const { node, chain, fn } of calls) {
    const judged = judgeCall(node, chain, context);
    if (judged) out.push({ node, fn, ...judged });
  }
  return out;
}

// ---------------------------------------------------------------- finding text

const ENTITY = 'An XML document can declare "entities": names that stand for other content. An external entity points at a file on your server or at a web address, and a parser that follows it puts that content into the document.';
const IMPACT = 'Someone who sends a crafted document can read files on your server, such as passwords and keys, or make your server call internal addresses.';
const VERIFY = 'Send your app a test document with <!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/hostname">]><a>&x;</a> (use any harmless local file on Windows). The reply must not contain the file\'s text. Then run VSG again.';

const BAD = {
  libxml: (d) => ({
    title: 'The XML parser is told to load things named inside the document it reads.',
    description: `The parse call switches on ${d}. ${ENTITY} The XML being parsed is not a fixed text written by you.`,
    fix: 'Remove noent, replaceEntities, dtdload and dtdvalid from the parser options (or set them to false) and add nonet: true. You may also refuse any input that contains "<!DOCTYPE" as extra protection; that does not replace removing the options.',
  }),
  entity: (d) => ({
    title: 'Your XML parsing code loads the file or web address that the document names.',
    description: `The ${d} reads a file or fetches an address taken from the document. ${ENTITY}`,
    fix: 'Remove the code that loads the named file or address. Reject any document that has a DOCTYPE section instead.',
  }),
  processor: (d) => ({
    title: 'Your XML value processor loads the file or web address that the document names.',
    description: `The function given as ${d} reads a file or fetches an address taken from the document. ${ENTITY}`,
    fix: 'Remove the file read or web request from that function. A value processor should only reformat the text it is given.',
  }),
  stylesheet: () => ({
    title: 'A visitor can supply the XSLT stylesheet your server runs.',
    description: 'XSLT is a small programming language for transforming XML. The stylesheet (the program) comes from the request.',
    fix: 'Keep stylesheets as files in your project and let the request choose only from a fixed list of names, for example const SHEETS = { invoice: "styles/invoice.xsl" }.',
    impact: 'A crafted stylesheet can read files, call internal addresses or keep the server busy until it stops answering.',
    verify: 'Send a different stylesheet in the request. The server must ignore or reject it. Then run VSG again.',
  }),
};

const UNSURE = {
  options: (d) => ['some XML parser options come from somewhere VSG does not read', `VSG could not tell whether ${d} is switched on: the options, or part of them, are built elsewhere.`, 'Write the options as a plain object in the parse call, without noent, replaceEntities, dtdload and dtdvalid, and add nonet: true.'],
  value: (d) => [`a parser option is set to a value VSG cannot work out (${d})`, `The option is written in the code, but whether ${d} is on is only known when the app runs.`, `Remove ${d} from the parser options, or write false.`],
  flags: () => ['the XML parser is given a list of parser flags that may load what a document names', 'VSG does not know every form of the flags option, so it cannot say what this list switches on.', 'Remove the flags option, or keep only XML_PARSE_NONET and flags that only change formatting. Never use XML_PARSE_NOENT, XML_PARSE_DTDLOAD or XML_PARSE_DTDVALID on XML from outside.'],
  file: (d) => [`XML read from a file is parsed with ${d} switched on, and VSG cannot vouch for that file`, 'The file is not part of the project, or the app writes to it, or its path is built where VSG cannot follow. If a visitor can put content there, they control what the parser loads.', `Remove ${d} from the parser options.`],
  processorunread: (d) => ['an XML value processor is in code VSG does not read', `${d} could not be followed from this file.`, 'Open that code and confirm no processor reads a file or fetches an address named by the document.'],
  doubtful: (d) => [`the XML parser has an option switched on that may let documents do more than hold data (${d})`, `VSG is not certain what ${d} allows in your version of the library.`, `Remove ${d} unless you know you need it, and never use it on XML from outside.`],
  limits: (d) => ['a safety limit on XML entity expansion has been raised very high', `${d} limits how much a small document can grow while it is read.`, 'Remove the setting so the library\'s default limit applies.'],
  loadsvalue: (d) => ['an XML value processor loads a file or web address taken from the document', `The function given as ${d} reads or fetches something the document controls.`, 'Confirm the value is checked against a fixed list before anything is loaded.'],
  handler: (d) => ['an XML entity handler is in code VSG cannot read', `The ${d} handler could not be followed.`, 'Open the handler and confirm it never reads a file or fetches an address named by the document.'],
  entityload: (d) => ['an XML entity handler reads a file or fetches an address', `VSG cannot tell whether the ${d} takes the location from the document.`, 'Confirm the location is fixed by you and not taken from the document.'],
  xmldom: () => ['the old "xmldom" package is parsing XML that may come from outside', 'The package without the @xmldom scope is no longer maintained and has known problems with how it handles entities and malformed documents.', 'Replace it: run npm uninstall xmldom and npm install @xmldom/xmldom, then import from "@xmldom/xmldom".'],
  stylesheetunknown: () => ['VSG cannot tell where an XSLT stylesheet comes from', 'A stylesheet is a program. If a visitor can supply it, they control what it does.', 'Confirm the stylesheet is a file in your project and that no request value can change which one is used, except from a fixed list.'],
};

function buildFinding(file, record, subject, issue) {
  const unsure = issue.level !== 'bad';
  const ruleId = unsure ? UNVERIFIED : RULE;
  const line = lineOf(record.node);
  const where = `line ${line} of ${safeText(file)}`;
  const detail = safeText(issue.detail ?? '', 80);
  let text;
  if (unsure) {
    const [what, note, fix] = UNSURE[issue.why](detail);
    text = { title: `Could not verify: ${what}.`, description: `${note} Look at ${where}.`, impact: IMPACT, fix, verify: VERIFY };
  } else {
    const t = BAD[issue.why](detail);
    text = { impact: IMPACT, verify: VERIFY, ...t, description: `${t.description} Found on ${where}.` };
  }
  return {
    category: 'code', tool: 'vsg', ruleId, subject, key: `${ruleId}:${subject}`, severity: unsure ? 'medium' : 'high', confidence: unsure ? 'low' : 'high', unverified: unsure,
    cwe: [issue.why.startsWith('stylesheet') ? 'CWE-91' : 'CWE-611'], location: { file, line }, ...text,
    evidence: `${safeText(file)}:${line} ${safeText(record.name, 40)}`,
  };
}

function unreadFinding(file, why) {
  const subject = `file:${safeText(file)}`;
  return {
    category: 'code', tool: 'vsg', ruleId: UNVERIFIED, subject, key: `${UNVERIFIED}:${subject}`, severity: 'medium', confidence: 'low', unverified: true,
    cwe: ['CWE-611'], location: { file },
    title: 'Could not verify: a code file could not be read, so its XML parsing was not checked.',
    description: `${safeText(file)} ${why}.`,
    impact: IMPACT,
    fix: `Fix the syntax error in ${safeText(file)}, or split the file if it is larger than 1 MiB.`,
    verify: 'Confirm the project builds, then run VSG again.',
    evidence: `${safeText(file)} not checked`,
  };
}

function skippedFinding(file, why) {
  const subject = `file:${safeText(file)}`;
  return {
    category: 'code', tool: 'vsg', ruleId: UNVERIFIED, subject, key: `${UNVERIFIED}:${subject}`, severity: 'medium', confidence: 'low', unverified: true,
    cwe: ['CWE-611'], location: { file },
    title: 'Could not verify: a file that seems to parse XML was not checked.',
    description: `${safeText(file)} ${why}.`,
    impact: IMPACT,
    fix: `Open ${safeText(file)} and confirm no parser there has noent, replaceEntities, dtdload or dtdvalid switched on.`,
    verify: VERIFY,
    evidence: `${safeText(file)} not checked`,
  };
}

// ---------------------------------------------------------------- run

export async function run(ctx) {
  const project = projectFor(ctx);
  const records = [];
  const bad_ = new Map();
  const files = [...codeFiles(ctx)];
  const shared = { writers: writersOf(project, files), files: projectFiles(ctx) };
  for (const { file, text } of files) {
    if (text === null) { bad_.set(file, 'could not be read (it may be larger than 1 MiB or not be text)'); continue; }
    if (!RELEVANT.test(text)) continue;
    const found = analyzeFile(project, file, shared);
    if (!found) { bad_.set(file, 'has a syntax error VSG cannot get past'); continue; }
    for (const r of found) records.push({ ...r, file, start: r.node.start, base: `call:${safeText(file)}#${safeText(r.fn, 80)}:${safeText(r.name, 40)}` });
  }

  const findings = [];
  const subjects = [];
  for (const [record, subject] of numberSubjects(records)) {
    const issue = record.issues.find((i) => i.level === 'bad') ?? record.issues[0];
    if (issue) findings.push(buildFinding(record.file, record, subject, issue));
    subjects.push({ id: subject, file: record.file, state: !issue ? 'safe' : issue.level === 'bad' ? 'vulnerable' : 'unverified' });
  }
  for (const [file, why] of bad_) findings.push(unreadFinding(file, why));
  for (const { file, why } of skippedCode(ctx, files, RELEVANT)) findings.push(skippedFinding(file, why));

  const reason = bad_.size ? `degraded: could not read or parse ${[...bad_.keys()].map((f) => safeText(f)).join(', ')}` : records.length ? `checked ${records.length} XML parser call(s)` : `found no parser call VSG can read in ${files.length} code file(s); this is not a statement that there is none`;
  return { status: 'ran', degraded: bad_.size > 0, reason, findings, subjects, evidence: { calls: records.length, unread: [...bad_.keys()] } };
}

export default { id, title, modes, requiredIn, applies, run };
