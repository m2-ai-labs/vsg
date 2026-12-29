// service-role-browser: a Supabase client made with the service-role key in code that ships to the browser.
// Behavior spec: docs/checks/service-role-browser.md. Reads source text and syntax trees only; nothing is run or imported.
import { dottedName, lineOf, unwrap, walk } from '../_lib/js-ast.mjs';
import { jwtClaims } from '../_lib/secrets.mjs';
import { projectFiles, readText } from '../_lib/source.mjs';
import { browserView, CDN, packageImports, SECRET_SETTING, sorted, visit } from './browser.mjs';
import { isCall, keyOf, objectOf, origins, propName } from './trace.mjs';

export const id = 'service-role-browser';
export const title = 'The Supabase service-role key stays on the server';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'supabase-service-role-in-browser';
const UNVERIFIED = 'supabase-service-role-unverified';
// the names a setting that holds the master key goes by; a name that says anon or publishable is the public key
const PUBLIC_NAME = /ANON|PUBLISHABLE/i;
const SERVICE_NAME = /SERVICE[_-]?(?:ROLE|KEY|TOKEN|SECRET)|SECRET[_-]?KEY|SUPABASE[_-]?SECRET|(?:ADMIN|MASTER)[_-]?(?:KEY|TOKEN|SECRET)/i;
// a signed-in visitor's own token, sent next to the public key
const SESSION_TOKEN = /^(?!.*(?:service|admin|secret|master)).*(?:token|^session|^clerk)/i;
const CDN_SUPABASE = /['"]https:\/\/[^'"]*@supabase\/supabase-js[^'"]*['"]/;
// what a file must not contain to count as having handed the database work to the server
const handlesDatabaseKey = (text) => /create(?:Browser|Server)?Client\s*[<(]|\/rest\/v1|\/auth\/v1|sb_secret_|\beyJ[A-Za-z0-9_-]{8,}\./.test(text) || SECRET_SETTING.test(text);
const MAKERS = { '@supabase/supabase-js': /^createClient$/, '@supabase/ssr': /^create(?:Browser|Server)Client$/ };

export function applies(ctx) {
  // the library can also be loaded straight from a script host, with nothing in package.json
  if (ctx.detection.supabase || (ctx.repo && projectFiles(ctx).some((f) => /\.(?:[cm]?[jt]sx?|vue|svelte|html?)$/i.test(f) && CDN_SUPABASE.test(readText(ctx, f) ?? '')))) return true;
  return { applies: false, reason: 'the project does not use Supabase' };
}

/** The setting name or kind of one value: { state: 'service' | 'public' | 'unknown', from }. */
function keyState(list) {
  let unknown = false;
  for (const o of list) {
    if (o.kind === 'env') {
      const name = o.name ?? '';
      if (PUBLIC_NAME.test(name)) continue;
      if (SERVICE_NAME.test(name)) return { state: 'service', from: /^\w{3,80}$/.test(name) ? `the environment variable ${name}` : 'an environment variable' };
      unknown = true;
    } else if (o.kind === 'literal') {
      if (/^sb_secret_/.test(o.value) || (o.value.startsWith('eyJ') && jwtClaims(o.value)?.role === 'service_role')) return { state: 'service', from: 'a secret key written in the code' };
    } else if (o.kind === 'unknown') unknown = true;
  }
  return unknown ? { state: 'unknown', from: 'a value VSG cannot trace' } : { state: 'public', from: 'a public key' };
}

/** True when a header value is built from the signed-in visitor's token. */
function visitorToken(value) {
  let found = false;
  walk(value, (n) => {
    const name = n.type === 'Identifier' ? n.name : null;
    if (name && SESSION_TOKEN.test(name)) found = true;
    return !found;
  });
  return found;
}

/** The key headers inside the options of a client (global.headers and the like): [{ state, from }]. */
function optionKeys(options, scope, ref) {
  const out = [];
  const unread = { state: 'unknown', from: 'options VSG cannot read' };
  const scan = (node, at, from, depth) => {
    const n = unwrap(node);
    if (!n || n.type === 'NullLiteral' || (n.type === 'Identifier' && n.name === 'undefined')) return;
    if (n.type === 'LogicalExpression') { if (n.operator !== '&&') scan(n.left, at, from, depth); scan(n.right, at, from, depth); return; }
    if (n.type === 'ConditionalExpression') { scan(n.consequent, at, from, depth); scan(n.alternate, at, from, depth); return; }
    const object = objectOf(n, at, from);
    if (!object || depth > 4) { out.push(unread); return; }
    for (const p of object.node.properties) {
      if (p.type === 'SpreadElement') scan(p.argument, object.scope, object.ref, depth + 1);
      else if (p.type !== 'ObjectProperty') continue;
      else if (/^(?:apikey|authorization)$/i.test(keyOf(p) ?? '')) {
        const key = keyState(origins(p.value, object.scope, object.ref));
        out.push(key.state === 'unknown' && visitorToken(p.value) ? { state: 'public', from: 'the visitor token' } : key);
      } else if (/^(?:global|headers)$/.test(keyOf(p) ?? '')) scan(p.value, object.scope, object.ref, depth + 1);
    }
  };
  if (options) scan(options, scope, ref, 0);
  return out;
}

/** Every Supabase client made in one file: [{ line, maker, key: 'service' | 'public' | 'unknown', from, place, exported }]. */
function clientsIn(view, file, program) {
  const imports = packageImports(program);
  const maker = (callee) => {
    const name = dottedName(callee);
    if (!name) return null;
    const [head, member] = name.split('.');
    const from = imports.get(head);
    if (!from) return null;
    const called = member ?? from.imported;
    return MAKERS[from.pkg]?.test(called) ? called : null;
  };
  // names the module hands to other files
  const exported = new Set();
  for (const s of program.body) {
    if (s.type === 'ExportNamedDeclaration') {
      if (s.declaration?.id) exported.add(s.declaration.id.name);
      for (const d of s.declaration?.declarations ?? []) if (d.id.name) exported.add(d.id.name);
      if (!s.source) for (const x of s.specifiers) exported.add(x.local.name);
    } else if (s.type === 'ExportDefaultDeclaration') {
      exported.add(s.declaration.id?.name ?? s.declaration.name ?? 'default');
    }
  }
  const out = [];
  const ref = { file, program, project: view.project, view };
  visit(program, (node, scope) => {
    if (!isCall(node)) return;
    const name = maker(node.callee);
    if (!name) return;
    const [, second, third] = node.arguments;
    const keys = [...(second ? [keyState(origins(second, scope, ref))] : []), ...optionKeys(third, scope, ref)];
    const found = keys.find((k) => k.state === 'service') ?? keys.find((k) => k.state === 'unknown') ?? { state: 'public', from: 'a public key' };
    const top = scope[1];
    const direct = top?.type === 'ExportDefaultDeclaration' || (top?.type === 'ExportNamedDeclaration' && top.declaration);
    const declaration = top?.type === 'ExportNamedDeclaration' ? top.declaration : top;
    const holders = [declaration?.id?.name, ...(declaration?.declarations ?? []).map((d) => d.id.name)].filter(Boolean);
    out.push({
      line: lineOf(node) ?? 1, start: node.start, maker: name, key: found.state, from: found.from,
      place: view.placeOf(file, node, scope), exported: direct || holders.some((h) => exported.has(h)),
    });
  });
  return out.sort((a, b) => a.start - b.start);
}

const IMPACT = 'The service-role key skips every row level security rule (the database rules that limit each person to their own data). Anyone who gets it can read, change and delete all data of all your users.';
const VERIFY = 'In the Supabase dashboard (Project Settings, API keys), copy the last 12 characters of the secret or service-role key. Build the app and search the built browser files (for example dist/ or .next/static/) for those characters, in your own editor, without pasting the key into a chat. Nothing should be found. Then rerun VSG.';
const FIX = 'Keep the service-role client in a server-only file that starts with `import "server-only"`, and use it only in server routes or server actions that first check who is signed in. In browser code, create the client with the anon (publishable) key and add row level security rules. If this app was ever deployed or shared with the key inside, replace the service-role key in the Supabase dashboard.';

function finding(file, client, verdict) {
  const subject = `file:${file}`;
  const bad = verdict.kind === 'vulnerable';
  const rule = bad ? RULE : UNVERIFIED;
  const via = verdict.via ? ` The browser file ${verdict.via} imports it, so it is bundled for every visitor.` : ' This file is browser code.';
  const why = {
    vulnerable: {
      title: 'The database master key is used in code that reaches the browser',
      description: `This file creates a Supabase client with the key from ${client.from}.${via}`,
    },
    shared: {
      title: 'Could not verify: the database master key sits in a file that browser code could import',
      description: `This file exports both a normal Supabase client and one made with ${client.from}, and has no \`import "server-only"\`. No browser file imports it today, but one wrong import would put the master key code in the browser. Move the service-role client into its own server-only file.`,
    },
    unparsed: {
      title: 'Could not verify: a file that VSG could not read imports the database master key client',
      description: `${verdict.importer} imports this file and could not be parsed, so VSG cannot tell whether it is browser code. Fix its syntax, or check by hand that it never runs in the browser.`,
    },
    untraced: {
      title: 'Could not verify: which database key this browser code uses',
      description: `This file creates a Supabase client with ${client.from}.${via} Check by hand that it can only be the anon (publishable) key or the signed-in visitor's own token, never the service-role or secret key.`,
    },
    guarded: {
      title: 'Could not verify: the database master key client is behind a browser test',
      description: `This file creates a Supabase client with the key from ${client.from} inside a \`typeof window\` test, in code that reaches the browser. Check by hand that this branch only runs on the server, or better, move it into a server-only file.`,
    },
  }[verdict.why];
  return {
    category: 'supabase', tool: 'vsg', ruleId: rule, key: `${rule}:${subject}`, subject,
    severity: bad ? 'critical' : 'medium', confidence: bad ? 'high' : 'low', unverified: !bad,
    cwe: ['CWE-798'], location: { file, line: client.line }, title: why.title, description: why.description, impact: IMPACT, fix: bad ? FIX : `If this can be the service-role or secret key: ${FIX}`, verify: VERIFY,
    evidence: `${file}:${client.line} ${client.maker}(...) with ${client.from}${verdict.via ? `; imported from ${verdict.via}` : ''}`,
  };
}

export async function run(ctx) {
  const view = browserView(ctx);
  const clients = new Map(); // file -> clients
  const broken = [];
  for (const file of view.files) {
    const text = view.text(file);
    if (!text.includes('@supabase/') || !/create(?:Browser|Server)?Client/.test(text)) continue;
    const program = view.program(file);
    if (!program) { broken.push(file); continue; }
    const found = clientsIn(view, file, program);
    if (found.length) clients.set(file, found);
  }
  const targets = [...clients].filter(([, list]) => list.some((c) => c.key !== 'public' && c.place !== 'server')).map(([file]) => file);
  const places = targets.length ? view.judge(targets) : new Map();

  const findings = [];
  const subjects = [];
  const unparsedImporters = new Set();
  for (const file of sorted(clients.keys())) {
    const list = clients.get(file);
    const risky = list.filter((c) => c.key !== 'public' && c.place !== 'server').sort((a, b) => (a.key === 'service' ? 0 : 1) - (b.key === 'service' ? 0 : 1));
    const where = places.get(file);
    let verdict = null;
    let client = risky[0];
    if (risky.length) {
      const master = risky.filter((c) => c.key === 'service');
      const open = master.find((c) => c.place === 'file');
      if (where.browser && open) { client = open; verdict = { kind: 'vulnerable', why: 'vulnerable', via: where.via }; }
      else if (where.browser) verdict = { why: master.length ? 'guarded' : 'untraced', via: where.via };
      else if (where.unparsedImporter) { verdict = { why: 'unparsed', importer: where.unparsedImporter }; unparsedImporters.add(where.unparsedImporter); }
      else if (!view.isServerPlace(file) && master.some((c) => c.exported) && list.some((c) => c.key === 'public' && c.exported)) verdict = { why: 'shared' };
    }
    if (verdict) findings.push(finding(file, client, verdict));
    subjects.push({ id: `file:${file}`, file, state: !verdict ? 'safe' : verdict.kind === 'vulnerable' ? 'vulnerable' : 'unverified' });
  }

  // A file that stopped making a client and now asks the app's own server is a subject too, so that a retest can confirm the
  // repair. Only when nothing at all is reported: otherwise the key may simply have moved to the file that is.
  if (!findings.length) {
    const serverHasIt = [...clients].some(([file, list]) => view.isServerPlace(file) || list.some((c) => c.place === 'server'));
    for (const file of view.files) {
      if (!clients.has(file) && view.handsOver(file, handlesDatabaseKey, serverHasIt)) subjects.push({ id: `file:${file}`, file, state: 'safe' });
    }
    subjects.sort((a, b) => (a.id < b.id ? -1 : 1));
  }

  const bad = sorted(new Set([...view.unreadable, ...broken, ...unparsedImporters]));
  const reason = bad.length ? `degraded: could not read or parse ${bad.slice(0, 10).join(', ')}${bad.length > 10 ? ` and ${bad.length - 10} more` : ''}` : `checked ${clients.size} file(s) that create a Supabase client`;
  return { status: 'ran', degraded: bad.length > 0, reason, findings, subjects, evidence: { clientFiles: clients.size, unread: bad } };
}
