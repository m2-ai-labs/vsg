// server-action-auth: a Next.js server action that writes data with no sign-in check. Behavior spec: docs/checks/server-action-auth.md.
// Reads source text and its syntax tree only: nothing here runs project code. The judgment lives in ../_lib/auth-flow.mjs.
import { createAnalyzer, explain, helperFindings, signInAdvice, verdictOf } from '../_lib/auth-flow.mjs';
import { CHECK_LIMIT, limitedFinding, worksSignedOut } from '../_lib/signed-out.mjs';
import { COULD_NOT_TELL, couldNotTell, DECIDE, openFinding, privilegedName, privilegedPlace, protection, reachable, strongSignal, unsettledTitle, VERIFY_CALLER, whoMayCall } from '../_lib/exposure.mjs';
import { directivesOf, isFunction, lineOf, unwrap, walk } from '../_lib/js-ast.mjs';
import { isDeclarationFile, isTestPath } from '../_lib/test-files.mjs';

export const id = 'server-action-auth';
export const title = 'Server actions that change data check who is calling';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'nextjs-action-write-no-auth';
const UNVERIFIED = 'nextjs-action-auth-unverified';

const SOURCE_FILE = /\.(?:js|jsx|ts|tsx|mjs|mts|cjs|cts)$/i;

export function applies(ctx) {
  return ctx.detection.nextjs ? true : { applies: false, reason: 'this project does not use Next.js' };
}

// ---- small syntax helpers ----

const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
const isCall = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression';

/** Last name of an expression: `a.b.c` gives "c", `c` gives "c". */
function finalName(node) {
  const n = unwrap(node);
  if (n?.type === 'Identifier') return n.name;
  if (!isMember(n)) return null;
  if (n.computed) return n.property.type === 'StringLiteral' ? n.property.value : null;
  return n.property.name ?? null;
}

/** Function held by a binding's value: the function itself, or the function handed to a wrapper such as cache(async () => {}). */
function heldFunction(init) {
  const value = unwrap(init);
  if (isFunction(value)) return value;
  if (isCall(value)) return value.arguments.map(unwrap).find(isFunction) ?? null;
  return null;
}

/** Looks a name up among the statements of one block or program. undefined: not declared here. null: declared, but not a function. */
function declaredIn(statements, name) {
  for (const statement of statements) {
    const s = statement.type === 'ExportNamedDeclaration' || statement.type === 'ExportDefaultDeclaration' ? statement.declaration : statement;
    if (s?.type === 'FunctionDeclaration' && s.id?.name === name) return s;
    if (s?.type === 'VariableDeclaration') {
      for (const d of s.declarations) if (d.id.type === 'Identifier' && d.id.name === name) return heldFunction(d.init);
    }
  }
  return undefined;
}

function importedNames(program) {
  const names = new Set();
  for (const s of program.body) {
    if (s.type === 'ImportDeclaration' && s.importKind !== 'type') for (const spec of s.specifiers) names.add(spec.local.name);
  }
  return names;
}

// ---- finding the actions ----

const keyName = (key) => key?.name ?? (typeof key?.value === 'string' ? key.value : null);

/** The name a node gives to a function: its own, or the variable, property or assignment that holds it. */
function ownName(node, parent) {
  if (node.id?.name) return node.id.name;
  if (node.type === 'ObjectMethod' || node.type === 'ClassMethod') return keyName(node.key);
  if (parent?.type === 'VariableDeclarator') return keyName(parent.id);
  if (parent?.type === 'ObjectProperty') return keyName(parent.key);
  if (parent?.type === 'AssignmentExpression') return finalName(parent.left);
  return null;
}

/** Exported async functions of a 'use server' module: Map of function node to exported name. */
function exportedActions(program) {
  const actions = new Map();
  const add = (fn, name) => { if (fn && isFunction(fn) && fn.async && !actions.has(fn)) actions.set(fn, name); };
  const local = (name) => declaredIn(program.body, name);
  for (const s of program.body) {
    if (s.type === 'ExportNamedDeclaration') {
      const d = s.declaration;
      if (d?.type === 'FunctionDeclaration') add(d, d.id.name);
      if (d?.type === 'VariableDeclaration') {
        for (const v of d.declarations) {
          const value = unwrap(v.init);
          if (isFunction(value)) add(value, keyName(v.id));
        }
      }
      if (!s.source && s.exportKind !== 'type') {
        for (const spec of s.specifiers) {
          if (spec.local) add(local(spec.local.name), spec.exported.name ?? spec.exported.value);
        }
      }
    }
    if (s.type === 'ExportDefaultDeclaration') {
      const d = unwrap(s.declaration);
      if (d.type === 'Identifier') add(local(d.name), d.name);
      else add(d, d.id?.name ?? 'default');
    }
  }
  return actions;
}

/** Every server action in a module, in source order: { node, name, label, outer }. */
function findActions(program) {
  const exported = directivesOf(program).includes('use server') ? exportedActions(program) : new Map();
  const actions = [];
  walk(program, (node, ancestors) => {
    if (!isFunction(node) || !(exported.has(node) || directivesOf(node).includes('use server'))) return;
    const outer = [...ancestors];
    let name = exported.get(node) ?? ownName(node, outer.at(-1));
    let label = `"${name}"`;
    if (!name) {
      let enclosing = null;
      for (let i = outer.length - 1; i >= 0 && !enclosing; i--) {
        if (isFunction(outer[i])) enclosing = ownName(outer[i], outer[i - 1]);
        else if (outer[i].type === 'VariableDeclarator') enclosing = keyName(outer[i].id);
      }
      name = `${enclosing ?? 'module'}:inline`;
      label = enclosing ? `written inline in "${enclosing}"` : 'written inline';
    }
    actions.push({ node, name, label, outer });
  });
  return actions;
}

/** findActions plus `key`, the name made unique within the file: a repeated name gets ":2", ":3" and so on. */
export function serverActions(program) {
  const seen = new Map();
  return findActions(program).map((action) => {
    const count = (seen.get(action.name) ?? 0) + 1;
    seen.set(action.name, count);
    return { ...action, key: count > 1 ? `${action.name}:${count}` : action.name };
  });
}

/**
 * Exports of a 'use server' module that are actions but are not written as a function there, so the check above cannot judge them:
 * a wrapped action (`export const save = withAuth(...)`), an imported function exported again, or a re-export. [{ name, line }]
 */
export function indirectActionExports(program) {
  if (!directivesOf(program).includes('use server')) return [];
  const imports = importedNames(program);
  const out = [];
  const add = (name, node) => out.push({ name, line: lineOf(node) ?? 1 });
  const wrapped = (value) => ['CallExpression', 'OptionalCallExpression', 'Identifier', 'MemberExpression'].includes(value?.type);
  const indirectLocal = (name) => imports.has(name)
    || program.body.some((s) => (s.declaration ?? s).type === 'VariableDeclaration'
      && (s.declaration ?? s).declarations.some((d) => d.id.name === name && wrapped(unwrap(d.init))));
  for (const s of program.body) {
    if (s.exportKind === 'type') continue;
    if (s.type === 'ExportNamedDeclaration') {
      if (s.declaration?.type === 'VariableDeclaration') {
        for (const d of s.declaration.declarations) {
          if (!wrapped(unwrap(d.init))) continue;
          if (d.id.type === 'Identifier') add(d.id.name, d);
          // export const { create, remove } = createActions('posts')
          if (d.id.type === 'ObjectPattern') for (const p of d.id.properties) if (p.value?.type === 'Identifier') add(p.value.name, d);
        }
      }
      for (const spec of s.specifiers) {
        if (spec.exportKind === 'type') continue;
        if (s.source || indirectLocal(spec.local?.name)) add(spec.exported.name ?? spec.exported.value, s);
      }
    } else if (s.type === 'ExportDefaultDeclaration') {
      const d = unwrap(s.declaration);
      if (d.type === 'Identifier' ? indirectLocal(d.name) : wrapped(d)) add(d.type === 'Identifier' ? d.name : 'default', s);
    } else if (s.type === 'ExportAllDeclaration') add('*', s);
  }
  return out;
}

// ---- finding text ----

const PUBLIC_ENDPOINT = 'A server action is a public endpoint: anyone on the internet can call it directly with any values, even if the page that uses it is behind a login.';
const IMPACT = 'A stranger can create, change or delete data in your app, or send messages in its name, without an account.';
const VERIFY = 'Sign out and try the action: it must refuse and leave the data unchanged. Sign in as a second user and confirm you cannot change the first user\'s records. Then run VSG again.';

const reached = (write, file) => `${write.label} on line ${write.line} of ${file}`;

function vulnerableFinding(file, subject, label, line, write, advice, signal) {
  return {
    category: 'code', severity: 'high', confidence: 'high', cwe: ['CWE-862'], ruleId: RULE, tool: 'vsg', subject, key: `${RULE}:${subject}`,
    location: { file, line },
    title: `The server action ${label} changes data without checking who is calling it.`,
    description: `The action reaches ${reached(write, file)} and no sign-in check stops a signed-out caller before it. ${signal} ${PUBLIC_ENDPOINT}`,
    impact: IMPACT,
    fix: `In ${file}, in the server action ${label}, put a check before line ${write.line}. ${whoMayCall(advice)} `
      + 'For signed-in users, take the user id from the sign-in result, never from the form or the function arguments, and check their role if only admins may do this. '
      + 'If it really is meant for anyone, limit what it can write and record it in VSG as an accepted risk.',
    verify: VERIFY_CALLER,
    evidence: `${file}:${write.line} calls ${write.label}`,
  };
}

function ambiguousFinding(file, subject, label, line, write, why, open) {
  const at = write ? `The action reaches ${reached(write, file)}. ` : '';
  const onPurpose = !!open || why.type.startsWith('public-');
  return {
    category: 'code', severity: 'medium', confidence: 'low', unverified: true, cwe: ['CWE-862'], ruleId: UNVERIFIED, tool: 'vsg', subject, key: `${UNVERIFIED}:${subject}`,
    location: { file, line },
    title: unsettledTitle(`the server action ${label}`, onPurpose),
    description: `${at}${explain(why)} ${PUBLIC_ENDPOINT}`,
    impact: onPurpose ? 'If that is meant, what is left is how often it can be called; if it is not, a stranger can change or delete data.' : 'If any path reaches a change without a sign-in check, a stranger can change or delete data.',
    fix: open ? `In ${file}, look at the server action ${label} by hand. ${CHECK_LIMIT}` : `In ${file}, look at every path through the server action ${label} by hand. ${DECIDE}`
      + (why.type === 'setting' ? ` Open ${why.name} to see what it lets through; if it does its work later, it must be awaited.` : ''),
    verify: VERIFY,
    evidence: write ? `${file}:${write.line} calls ${write.label}` : `${file}:${line} uses ${why.name}`,
  };
}

function unfollowedFinding(file, error) {
  const subject = `file:${file}`;
  const why = error instanceof RangeError
    ? 'The code it runs through is nested or chained too deeply for VSG to follow (a very long expression, often generated).'
    : 'VSG hit an error of its own while reading it.';
  return {
    category: 'code', severity: 'medium', confidence: 'low', unverified: true, cwe: ['CWE-862'], ruleId: UNVERIFIED, tool: 'vsg', subject, key: `${UNVERIFIED}:${subject}`,
    location: { file },
    title: 'Could not verify: VSG could not follow a file with server actions to the end.',
    description: `${why} ${PUBLIC_ENDPOINT}`,
    impact: 'An action in this file could let a stranger change or delete data, and this scan would not see it.',
    fix: `Check by hand who can call each server action in ${file} that changes data.`,
    verify: 'Run VSG again and confirm this item is gone.',
    evidence: `${file} was not judged`,
  };
}

function unparsedFinding(file) {
  const subject = `file:${file}`;
  return {
    category: 'code', severity: 'medium', confidence: 'low', unverified: true, cwe: ['CWE-862'], ruleId: UNVERIFIED, tool: 'vsg', subject,
    key: `${UNVERIFIED}:${subject}`,
    location: { file },
    title: 'Could not verify: a file with server actions could not be read as code.',
    description: `The file mentions "use server" but has a syntax error VSG cannot get past, so its server actions were not checked. ${PUBLIC_ENDPOINT}`,
    impact: 'An action in this file could let a stranger change or delete data, and this scan would not see it.',
    fix: `Fix the syntax error in ${file} (your build or editor will point to it). Until then, check by hand who can call each server action in it that changes data.`,
    verify: 'Confirm the project builds, then run VSG again.',
    evidence: `${file} contains "use server" and could not be parsed`,
  };
}

// ---- run ----

const STATE = { safe: 'safe', vulnerable: 'vulnerable', ambiguous: 'unverified' };

export async function run(ctx) {
  const analyzer = createAnalyzer(ctx);
  const { project } = analyzer;
  const publicTables = ctx.config?.publicTables ?? [];
  const findings = [];
  const subjects = [];
  const helperNotes = new Set();
  const badFiles = new Set();

  const gaveUp = new Set();
  const judged = []; // every action that was followed, for what the project protects
  const unknown = []; // actions where VSG could not tell who may call
  let current = null; // the module being judged, for advice that fits what it imports
  const report = (file, name, label, line, result, read = {}) => {
    const { writes = [], tested = false, looked = false, guarded = false } = read;
    const subject = `action:${file}#${name}`;
    const open = result.verdict === 'vulnerable';
    const entry = { area: file, name, looked, writes, guarded, checks: guarded || tested || writes.some((w) => w.st.level === 2), open: open && reachable(writes).length > 0, privileged: privilegedPlace(file) || privilegedName(name) };
    judged.push(entry);
    const { why } = result;
    const state = STATE[result.verdict];
    subjects.push({ id: subject, file, state });
    if (state === 'safe') return;
    const kind = worksSignedOut(name.replace(/:\d+$/, ''));
    if (state === 'unverified') {
      if (COULD_NOT_TELL.has(why.type)) unknown.push(`${file}#${name}`);
      else findings.push(ambiguousFinding(file, subject, label, line, result.write, why, kind));
      return;
    }
    const module = current;
    const where = `The server action ${label}`;
    const common = { where, reached: `reaches ${reached(result.write, file)}`, file, line, ruleId: RULE, subject, key: `${RULE}:${subject}`, evidence: `${file}:${result.write.line} calls ${result.write.label}` };
    findings.push(entry);
    entry.report = (known) => {
      if (kind) return limitedFinding({ ...common, kind });
      const signal = strongSignal(entry, known);
      return signal ? vulnerableFinding(file, subject, label, line, result.write, signInAdvice(analyzer, module, "throw new Error('Not signed in')"), signal) : openFinding(common);
    };
  };

  const judge = (file) => {
    const source = project.text(file);
    if (source === null) { badFiles.add(file); return; }
    if (!source.includes('use server')) return;
    const module = project.load(file);
    if (!module) { findings.push(unparsedFinding(file)); badFiles.add(file); return; }
    current = module;

    const actions = serverActions(module.program);
    const actionNodes = new Set(actions.map((a) => a.node));
    for (const action of actions) {
      const { writes, helperNotes: notes, ...seen } = analyzer.analyze(action.node, module, { outer: action.outer, skip: actionNodes, input: 'arguments' });
      for (const note of notes) helperNotes.add(note);
      report(file, action.key, action.label, lineOf(action.node), verdictOf(writes, { publicTables, ...seen }), { writes, ...seen });
    }

    // Actions that are not written as a function here: wrapped, imported or exported again.
    const seen = new Set(actions.map((a) => a.name));
    const listed = [];
    for (const { name, line } of indirectActionExports(module.program)) {
      if (name !== '*') { listed.push({ name, line, from: file, exportName: name }); continue; }
      for (const star of module.stars) {
        const target = project.resolve(file, star).file;
        const other = target ? project.load(target) : null;
        if (!other) listed.push({ name: `* from ${star}`, line, opaque: star });
        else if (!other.useServer) for (const exportName of [...other.exports.keys()].sort()) listed.push({ name: exportName, line, from: target, exportName });
      }
    }
    for (const item of listed) {
      if (seen.has(item.name)) continue;
      seen.add(item.name);
      const label = `"${item.name}"`;
      const opaque = (name) => report(file, item.name, label, item.line, { verdict: 'ambiguous', write: null, why: { type: 'wrapper', name } });
      if (item.opaque) { opaque(item.opaque); continue; }
      const found = analyzer.entry(item.from, item.exportName);
      for (const note of found.helperNotes) helperNotes.add(note);
      if (found.kind === 'opaque') opaque(found.name);
      else if (found.kind === 'call') {
        if (/action|^with|handler/i.test(found.name)) opaque(found.name);
      } else if (found.kind === 'function') {
        // an action exported again from another "use server" file is judged in that file
        if (found.module.file !== file && found.module.useServer) continue;
        const { writes, helperNotes: notes, ...read } = analyzer.analyze(found.fn, found.module, { outer: found.outer, authRequest: found.authRequest, input: 'arguments' });
        for (const note of notes) helperNotes.add(note);
        report(file, item.name, label, item.line, verdictOf(writes, { publicTables, guard: found.guard, wrapper: found.wrapper, wrapperExcused: found.excused, ...read }), { writes, ...read, guarded: found.guard === 'checked' });
      }
    }
  };
  for (const file of [...project.files].sort()) {
    if (!SOURCE_FILE.test(file) || isTestPath(file) || isDeclarationFile(file)) continue;
    const before = [findings.length, subjects.length, judged.length, unknown.length];
    try { judge(file); } catch (error) {
      [findings.length, subjects.length, judged.length, unknown.length] = before;
      gaveUp.add(file);
      findings.push(unfollowedFinding(file, error));
    }
  }
  // what one of them may be rated depends on all the others: each held its place in the list until now
  const known = protection(judged);
  findings.forEach((f, i) => { if (f.report) findings[i] = f.report(known); });
  findings.push(...helperFindings(helperNotes, UNVERIFIED));

  const problems = [];
  const unparsed = [...new Set([...project.unparsed])].sort();
  if (unparsed.length) problems.push(`could not parse ${unparsed.join(', ')}`);
  if (gaveUp.size) problems.push(`could not follow ${[...gaveUp].sort().join(', ')} to the end`);
  if (project.unread.size) problems.push(`could not read ${[...project.unread].sort().join(', ')}`);
  const note = couldNotTell(unknown, 'server action');
  return { status: 'ran', degraded: problems.length > 0, reason: problems.length ? `degraded: ${[...problems, note].filter(Boolean).join('; ')}` : note, findings, subjects, evidence: {} };
}

export default { id, title, modes, requiredIn, applies, run };
