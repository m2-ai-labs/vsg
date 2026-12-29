// route-auth: a Next.js route handler that writes data, sends mail or charges without checking who is calling.
// Behavior spec: docs/checks/route-auth.md. Reads source text and syntax trees only; the judgment lives in ../_lib/auth-flow.mjs.
import { CHECK_LIMIT, limitedFinding, worksSignedOut } from '../_lib/signed-out.mjs';
import { COULD_NOT_TELL, couldNotTell, DECIDE, openFinding, privilegedPlace, protection, reachable, routeArea, strongSignal, unsettledTitle, VERIFY_CALLER, whoMayCall } from '../_lib/exposure.mjs';
import path from 'node:path';
import { createAnalyzer, CREDENTIAL_HEADER, explain, helperFindings, signInAdvice, verdictOf } from '../_lib/auth-flow.mjs';
import { isFunction, lineOf, unwrap, walk } from '../_lib/js-ast.mjs';
import { isDeclarationFile, isTestPath } from '../_lib/test-files.mjs';
import { followHandler } from '../stripe-webhook/flow.mjs';
import { checksCallerFirst, routeFiles } from '../stripe-webhook/index.mjs';
import { findHandlers, loader } from '../stripe-webhook/project.mjs';

export const id = 'route-auth';
export const title = 'Route handlers that change data check who is calling';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'nextjs-route-write-no-auth';
const UNVERIFIED = 'nextjs-route-unverified';

const APP_METHODS = ['DELETE', 'GET', 'PATCH', 'POST', 'PUT'];
// Ready-made handlers from these packages authenticate (or sign-check) their own requests.
const SELF_GUARDED = /^(?:next-auth|@auth\/|@clerk\/|better-auth|inngest|uploadthing|@uploadthing\/|@kinde-oss\/|@workos-inc\/|@auth0\/|@supabase\/)/;

export function applies(ctx) {
  return ctx.detection.nextjs ? true : { applies: false, reason: 'this project does not use Next.js' };
}

// ---- Stripe webhooks belong to the stripe-webhook check ----

const isString = (n) => n?.type === 'StringLiteral';
const propName = (n) => (isString(n.property) ? n.property.value : n.computed ? null : n.property.name);
const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';

/** Signs that need no data flow: the handler reads Stripe's signature header or names the Stripe event type. */
function showsStripeSignature(program) {
  let found = false;
  const signature = (n) => isString(n) && n.value.toLowerCase() === 'stripe-signature';
  walk(program, (n) => {
    if (found) return false;
    if (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') {
      const callee = unwrap(n.callee);
      if (isMember(callee) && propName(callee) === 'get' && signature(n.arguments[0])) found = true;
    } else if (isMember(n)) {
      if (n.computed && signature(n.property)) found = true;
    } else if (n.type === 'ObjectPattern') {
      if (n.properties.some((p) => p.key && signature(p.key))) found = true;
    } else if (n.type === 'TSQualifiedName') {
      if (n.left.name === 'Stripe' && n.right.name === 'Event') found = true;
    }
    return !found;
  });
  return found;
}

/**
 * Returns isReceiver(subject): the stripe-webhook check follows the same handler and finds event data (`.data.object`, an event name
 * comparison) that came in with the request. The same reading of a fetch response or a database row is not a receiver.
 */
function receiverReader(ctx) {
  let handlers;
  const project = loader(ctx);
  const followed = new Map();
  const factsOf = (subject) => {
    handlers ??= new Map(findHandlers(project, { appMethods: APP_METHODS }).handlers.map((h) => [h.subject, h]));
    if (!followed.has(subject)) {
      const handler = handlers.get(subject);
      followed.set(subject, handler ? { handler, facts: followHandler(project, handler) } : null);
    }
    return followed.get(subject);
  };
  const isReceiver = (subject) => {
    const read = factsOf(subject);
    if (!read) return false;
    const { handler, facts } = read;
    // a signed-in app route that compares body.type with an event name is not a receiver: judge it here
    return facts.verified || facts.dataObject || (facts.requestCompare && !facts.otherProvider && !checksCallerFirst(ctx, handler));
  };
  /** True when the only thing the request is used for is to say which Stripe event to fetch back. */
  const onlyNamesAnEvent = (subject) => {
    const read = factsOf(subject);
    return !!read && !read.facts.inputUsed && !read.facts.consumed.length && !read.facts.truncated;
  };
  return { isReceiver, onlyNamesAnEvent };
}

// ---- middleware ----

/** The URL path a route file answers, with "x" standing in for each dynamic part. */
function urlPath(file, isPages) {
  const parts = file.split('/');
  const start = parts.lastIndexOf(isPages ? 'pages' : 'app');
  let rest = parts.slice(start + 1);
  rest = isPages ? [...rest.slice(0, -1), rest.at(-1).replace(/\.[^.]+$/, '')].filter((p, i, all) => !(i === all.length - 1 && p === 'index')) : rest.slice(0, -1);
  return `/${rest.filter((p) => !/^\(.*\)$|^@/.test(p)).map((p) => (p.startsWith('[') ? 'x' : p)).join('/')}`;
}

/** A Next.js matcher string as a regular expression, or null when it cannot be turned into one. */
function matcherPattern(matcher) {
  let out = '';
  for (let i = 0; i < matcher.length; i++) {
    const c = matcher[i];
    if (c === '(') {
      let depth = 1;
      let j = i + 1;
      for (; j < matcher.length && depth; j++) {
        if (matcher[j] === '\\') j++;
        else if (matcher[j] === '(') depth++;
        else if (matcher[j] === ')') depth--;
      }
      out += matcher.slice(i, j);
      i = j - 1;
    } else if (c === '/' && matcher[i + 1] === ':') {
      const m = /^\/:\w+([*+?])?/.exec(matcher.slice(i));
      out += m[1] === '*' ? '(?:/.*)?' : m[1] === '+' ? '/.+' : m[1] === '?' ? '(?:/[^/]+)?' : '/[^/]+';
      i += m[0].length - 1;
    } else if (c === ':') {
      const m = /^:\w+[*+?]?/.exec(matcher.slice(i));
      out += '[^/]*';
      i += (m?.[0].length ?? 1) - 1;
    } else out += c === '.' ? '\\.' : c;
  }
  // nested quantifiers in a project's own pattern could take forever to run
  if (out.length > 500 || /[*+]\)[*+{]/.test(out)) return null;
  try { return new RegExp(`^${out}/?$`); } catch { return null; }
}

// Packages whose ready-made middleware turns signed-out visitors away by itself.
const GUARDING_MIDDLEWARE = /^next-auth\/middleware$/;
const GUARDING_NAMES = /^(?:authMiddleware|authkitMiddleware|withMiddlewareAuthRequired)$/;
const SIGN_IN_CALL = /^(?:getToken|getServerSession|getSession|getUser|getClaims|currentUser|auth|getAuth|validateRequest|validateSession|validateSessionCookie|jwtVerify|verifyIdToken|verifySessionCookie|getIronSession|unsealData)$/;
const REJECTS = /^(?:redirect|rewrite|protect|redirectToSignIn|notFound|unauthorized|forbidden)$/;
/** Pages anyone has to reach: a path test naming one is an exemption from the check, not the list of what is checked. */
const PUBLIC_PATH = /^\/(?:login|log-in|signin|sign-in|signup|sign-up|register|auth|api\/auth|api\/public|public|_next)(?:\W|$)/i;

/** What one program does: does it look up who is calling, and does it turn anyone away? */
function guardSigns(program) {
  const signs = { signIn: false, rejects: false, readsCredential: false, serverSecret: false, nextAuth: false };
  walk(program, (n) => {
    if (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') {
      const callee = unwrap(n.callee);
      const name = isMember(callee) ? propName(callee) : callee.name;
      if (SIGN_IN_CALL.test(name ?? '') || (name === 'verify' && isMember(callee) && /jwt/i.test(callee.object.name ?? ''))) signs.signIn = true;
      // Clerk's auth.protect() both looks up the caller and turns them away
      if (GUARDING_NAMES.test(name ?? '') || (name === 'protect' && isMember(callee) && (callee.object.name ?? callee.object.callee?.name) === 'auth')) signs.signIn = signs.rejects = true;
      if (REJECTS.test(name ?? '')) signs.rejects = true;
      if (name === 'NextAuth') signs.nextAuth = true;
    } else if (n.type === 'ObjectProperty' && n.key?.name === 'status' && (n.value.value === 401 || n.value.value === 403)) signs.rejects = true;
    else if (isString(n) && CREDENTIAL_HEADER.test(n.value) && n.value.toLowerCase() !== 'cookie') signs.readsCredential = true;
    else if (isMember(n) && isMember(n.object) && n.object.object.name === 'process' && /SECRET|PASSWORD|KEY|TOKEN/.test(propName(n) ?? '')) signs.serverSecret = true;
    return true;
  });
  return signs;
}

export function middlewareReader(analyzer) {
  const { project } = analyzer;
  const read = new Map();

  /** { matchers, only, except } when this middleware could turn a signed-out request away, else null. */
  const inspect = (file) => {
    if (read.has(file)) return read.get(file);
    const module = project.load(file);
    // a middleware VSG cannot read might do anything
    let info = { matchers: null, only: [], except: [] };
    if (module) {
      const config = unwrap(module.bindings.get('config')?.node);
      const value = config?.type === 'ObjectExpression' ? config.properties.find((p) => p.key?.name === 'matcher')?.value : null;
      if (value) {
        info.matchers = [];
        for (const item of value.type === 'ArrayExpression' ? value.elements : [value]) {
          if (isString(item)) info.matchers.push(item.value);
          else if (item?.type === 'ObjectExpression') {
            const source = item.properties.find((p) => p.key?.name === 'source')?.value;
            info.matchers.push(isString(source) ? source.value : null);
          } else info.matchers.push(null);
        }
      }

      // the middleware itself and what it imports from the project
      const programs = new Set([module.program]);
      let unread = false;
      let guarding = false;
      const follow = (from, source, imported, depth) => {
        if (GUARDING_MIDDLEWARE.test(source)) guarding = true;
        const hit = project.imported(from, source, imported);
        if (hit.type === 'missing' || hit.type === 'unreadable' || hit.type === 'deep') unread = true;
        const next = hit.type === 'binding' || hit.type === 'namespace' ? hit.module : null;
        if (!next || programs.has(next.program)) return;
        programs.add(next.program);
        if (depth < 2) for (const i of next.imports.values()) follow(next.file, i.source, i.imported, depth + 1);
      };
      for (const i of module.imports.values()) follow(file, i.source, i.imported, 0);
      for (const e of module.exports.values()) if (e.source) follow(file, e.source, e.imported, 0);

      const all = [...programs].map(guardSigns);
      const has = (key) => all.some((s) => s[key]);
      // export default auth(...) / export { auth as middleware } of Auth.js
      const usesAuth = module.imports.has('auth') || module.exports.has('auth') || [...module.exports.values()].some((e) => e.imported === 'auth' || e.local === 'auth');
      const signIn = has('signIn') || (has('readsCredential') && has('serverSecret'));
      if (!unread && !guarding && !(has('nextAuth') && usesAuth) && !(signIn && has('rejects'))) info = null;
      // stronger than "might turn somebody away": it was read to the end and it asks for a session
      if (info) info.requires = !unread && ((has('nextAuth') && usesAuth) || (signIn && has('rejects')) || (guarding && info.only.length > 0));

      if (info) {
        walk(module.program, (n, ancestors) => {
          if (n.type !== 'CallExpression') return true;
          const callee = unwrap(n.callee);
          const name = isMember(callee) ? propName(callee) : callee.name;
          const negated = ancestors.some((x) => x.type === 'UnaryExpression' && x.operator === '!');
          if (name === 'startsWith' && isString(n.arguments[0]) && n.arguments[0].value.startsWith('/')) {
            const at = n.arguments[0].value;
            (negated || PUBLIC_PATH.test(at) ? info.except : info.only).push(at);
          }
          if (name === 'createRouteMatcher') {
            const variable = ancestors.at(-1)?.type === 'VariableDeclarator' ? ancestors.at(-1).id.name : '';
            for (const item of n.arguments[0]?.elements ?? []) {
              if (isString(item)) (/public/i.test(variable) || PUBLIC_PATH.test(item.value) ? info.except : info.only).push(item.value);
            }
          }
          return true;
        });
      }
    }
    read.set(file, info);
    return info;
  };

  // strict: only when the middleware names this address as one that needs a session, not merely that it could turn someone away
  return (routeFile, isPages, { strict = false } = {}) => {
    const parts = routeFile.split('/');
    const at = parts.lastIndexOf(isPages ? 'pages' : 'app');
    let root = parts.slice(0, at);
    if (root.at(-1) === 'src') root = root.slice(0, -1);
    const names = ['middleware.ts', 'middleware.js', 'proxy.ts', 'proxy.js', 'src/middleware.ts', 'src/middleware.js', 'src/proxy.ts', 'src/proxy.js'];
    const file = names.map((n) => path.posix.join(...root, n)).find((f) => project.files.has(f));
    const info = file ? inspect(file) : null;
    if (!info || (strict && !info.requires)) return null;
    const url = urlPath(routeFile, isPages);
    const matched = (list) => list.some((m) => m === null || (matcherPattern(m)?.test(url) ?? true));
    if (info.matchers && !matched(info.matchers)) return null;
    // a middleware that runs everywhere and names no address either way says nothing about this one
    const catchAll = !info.matchers || info.matchers.some((m) => m === null || matcherPattern(m)?.test('/zz-any/zz-path') !== false);
    if (strict && !info.only.length && !info.except.length && catchAll) return null;
    if (info.only.length) return matched(info.only) || info.only.some((t) => url.startsWith(t)) ? file : null;
    return info.except.some((t) => matcherPattern(t)?.test(url) || url.startsWith(t)) ? null : file;
  };
}

// ---- finding text ----

const PUBLIC_URL = 'A route handler is a public URL: anyone on the internet can send a request to it, even if no page in your app does.';
const IMPACT = 'A stranger can create, change or delete data, or send mail and create charges in your name, without an account.';
const VERIFY = 'Send the same request while signed out (for example with curl and no cookies): it must answer 401 or 403 and change nothing. Then run VSG again.';

const handlerName = (method, isPages) => (isPages ? 'The API route handler' : `The ${method} handler`);
const inSentence = (method, isPages) => handlerName(method, isPages).replace(/^The/, 'the');

function vulnerableFinding(file, subject, method, isPages, line, write, advice, signal) {
  return {
    category: 'code', severity: 'high', confidence: 'high', cwe: ['CWE-862'], ruleId: RULE, tool: 'vsg', subject, key: `${RULE}:${subject}`,
    location: { file, line },
    title: `${handlerName(method, isPages)} in ${file} changes data without checking who is calling it.`,
    description: `The handler reaches ${write.label} on line ${write.line} of ${file} and no sign-in check, signature check or secret comparison stops a stranger before it. ${signal} ${PUBLIC_URL}`,
    impact: IMPACT,
    fix: `In ${file}, in ${inSentence(method, isPages)}, put a check before line ${write.line}. ${whoMayCall(advice)}`,
    verify: VERIFY_CALLER,
    evidence: `${file}:${write.line} calls ${write.label}`,
  };
}

/** What the route is for when it has to work for somebody who is not signed in, by the last part of its address. */
const opensTo = (file, method, isPages) => (method === 'POST' || method === 'ANY' ? worksSignedOut(urlPath(file, isPages).split('/').at(-1)) : null);

function ambiguousFinding(file, subject, method, isPages, line, write, text, name, onPurpose) {
  const at = write ? `The handler reaches ${write.label} on line ${write.line} of ${file}. ` : '';
  const open = onPurpose || !!opensTo(file, method, isPages);
  return {
    category: 'code', severity: 'medium', confidence: 'low', unverified: true, cwe: ['CWE-862'], ruleId: UNVERIFIED, tool: 'vsg', subject, key: `${UNVERIFIED}:${subject}`,
    location: { file, line },
    title: unsettledTitle(`${inSentence(method, isPages)} in ${file}`, open),
    description: `${at}${text} ${PUBLIC_URL}`,
    impact: open ? 'If that is meant, what is left is how often it can be called; if it is not, a stranger can change or delete data.' : 'If any request reaches a change without being checked, a stranger can change or delete data.',
    fix: opensTo(file, method, isPages) ? `In ${file}, look at ${inSentence(method, isPages)} by hand. ${CHECK_LIMIT}` : `In ${file}, look at every path through ${inSentence(method, isPages)} by hand. ${DECIDE}`
      + (name ? ` Open ${name} to see what it lets through; if it does its work later, it must be awaited.` : ''),
    verify: VERIFY,
    evidence: write ? `${file}:${write.line} calls ${write.label}` : `${file}:${line} ${method} handler`,
  };
}

function unparsedFinding(file) {
  const subject = `file:${file}`;
  return {
    category: 'code', severity: 'medium', confidence: 'low', unverified: true, cwe: ['CWE-862'], ruleId: UNVERIFIED, tool: 'vsg', subject, key: `${UNVERIFIED}:${subject}`,
    location: { file },
    title: 'Could not verify: a route file could not be read as code.',
    description: `The file has a syntax error VSG cannot get past, or is too large to read, so its handlers were not checked. ${PUBLIC_URL}`,
    impact: 'A handler in this file could let a stranger change or delete data, and this scan would not see it.',
    fix: `Fix the syntax error in ${file}, or split the file if it is very large. Until then, check by hand who can call each handler in it that changes data.`,
    verify: 'Confirm the project builds, then run VSG again.',
    evidence: `${file} could not be parsed`,
  };
}

// ---- run ----

/** A file VSG gave up on part way: its handlers are unverified, and every other file is still judged. */
function unfollowedFinding(file, why) {
  const subject = `file:${file}`;
  return {
    category: 'code', severity: 'medium', confidence: 'low', unverified: true, cwe: ['CWE-862'], ruleId: UNVERIFIED, tool: 'vsg', subject, key: `${UNVERIFIED}:${subject}`,
    location: { file },
    title: 'Could not verify: VSG could not follow a route file to the end.',
    description: `${why} ${PUBLIC_URL}`,
    impact: 'A handler in this file could let a stranger change or delete data, and this scan would not see it.',
    fix: `Check by hand who can call each handler in ${file} that changes data.`,
    verify: 'Run VSG again and confirm this item is gone.',
    evidence: `${file} was not judged`,
  };
}

/** The plain reason for an error met while reading one file. */
export const whyUnfollowed = (error) => (error instanceof RangeError
  ? 'The code it runs through is nested or chained too deeply for VSG to follow (a very long expression, often generated).'
  : 'VSG hit an error of its own while reading it.');

const STATE = { safe: 'safe', vulnerable: 'vulnerable', ambiguous: 'unverified' };

export async function run(ctx) {
  const analyzer = createAnalyzer(ctx);
  const { project } = analyzer;
  const covering = middlewareReader(analyzer);
  const { isReceiver, onlyNamesAnEvent } = receiverReader(ctx);
  const publicTables = ctx.config?.publicTables ?? [];
  const findings = [];
  const subjects = [];
  const helperNotes = new Set();
  const badFiles = new Set();
  const judged = []; // every handler that was followed, for what the project protects
  const unknown = []; // subjects where VSG could not tell who may call

  const gaveUp = new Set();
  const judge = ({ file, isPages }) => {
    const module = project.load(file);
    if (!module) {
      badFiles.add(file);
      // an unreadable Stripe webhook is reported by the stripe-webhook check
      if (!(ctx.detection.stripe && /stripe/i.test(project.text(file) ?? ''))) findings.push(unparsedFinding(file));
      return;
    }
    // CommonJS can hand over a handler in shapes VSG does not read
    if (isPages && !module.exports.has('default') && !module.stars.length && /\b(?:module\.exports|exports\.\w+\s*=)/.test(project.text(file) ?? '')) {
      findings.push(unfollowedFinding(file, 'It exports with CommonJS in a way VSG cannot trace to a handler.'));
      return;
    }

    const names = isPages ? ['default'] : APP_METHODS.filter((m) => module.exports.has(m) || module.stars.length);
    for (const exportName of names) {
      const found = analyzer.entry(file, exportName);
      if (found.kind === 'none') continue;
      const method = isPages ? 'ANY' : exportName;
      const subject = `route:${file}#${method}`;
      const stripe = ctx.detection.stripe && (method === 'POST' || method === 'ANY')
        && (showsStripeSignature(module.program) || (found.module && found.module !== module && showsStripeSignature(found.module.program)) || isReceiver(subject));
      if (stripe) continue;
      const entry = module.exports.get(exportName);
      const line = (found.fn && found.module === module ? lineOf(found.fn) : lineOf(entry?.node ?? unwrap(module.bindings.get(entry?.local)?.node))) ?? 1;
      // where a guard may be there and VSG cannot read it, the check's note names the handler: it is a gap in what VSG saw, not a finding
      const unsure = (why, write = null, name = null) => {
        subjects.push({ id: subject, file, state: 'unverified' });
        if (COULD_NOT_TELL.has(why.type)) unknown.push(`${file}#${method}`);
        else findings.push(ambiguousFinding(file, subject, method, isPages, line, write, explain(why), name, why.type.startsWith('public-')));
      };

      if (found.kind === 'opaque' || found.kind === 'call') {
        const source = found.source ?? (found.kind === 'call' ? null : found.name);
        // A GET we cannot read is not worth a question; neither is a ready-made handler from an auth or job package.
        if (method === 'GET' || SELF_GUARDED.test(source ?? '')) continue;
        unsure({ type: 'wrapper' });
        continue;
      }
      if (!isFunction(found.fn)) continue;

      const { writes, helperNotes: notes, tested, looked, ...read } = analyzer.analyze(found.fn, found.module, {
        outer: found.outer, authRequest: found.authRequest, fetchedEvent: !!ctx.detection.stripe && onlyNamesAnEvent(subject),
      });
      for (const note of [...notes, ...found.helperNotes]) helperNotes.add(note);
      const result = verdictOf(writes, { publicTables, guard: found.guard, wrapper: found.wrapper, wrapperExcused: found.excused, ...read });
      // Only creating a payment that takes nothing price-like from the request is public by design, like a contact form.
      const onlyFixedPayments = writes.length > 0 && writes.every((w) => w.fixedPayment);
      const open = result.verdict === 'vulnerable';
      const guarded = found.guard === 'checked';
      const entryFacts = { area: routeArea(file), name: file, looked, writes, guarded, checks: guarded || tested || writes.some((w) => w.st.level === 2), open: open && reachable(writes).length > 0, privileged: privilegedPlace(file) };
      judged.push(entryFacts);
      if (result.verdict === 'safe' || onlyFixedPayments) { subjects.push({ id: subject, file, state: STATE.safe }); continue; }
      if (result.verdict === 'ambiguous') { unsure(result.why, result.write, result.why.type === 'setting' ? result.why.name : null); continue; }
      const middleware = covering(file, isPages);
      if (middleware) { unsure({ type: 'middleware' }); continue; }
      subjects.push({ id: subject, file, state: STATE.vulnerable });
      findings.push(entryFacts);
      entryFacts.report = (known) => {
        const where = `${handlerName(method, isPages)} in ${file}`;
        const reached = `reaches ${result.write.label} on line ${result.write.line} of ${file}`;
        const common = { where, reached, file, line, ruleId: RULE, subject, key: `${RULE}:${subject}`, evidence: `${file}:${result.write.line} calls ${result.write.label}` };
        // the last part of the address that has a name: /api/auth/forgot-password
        const kind = opensTo(file, method, isPages);
        if (kind) return limitedFinding({ ...common, kind });
        const signal = strongSignal(entryFacts, known);
        return signal ? vulnerableFinding(file, subject, method, isPages, line, result.write, signInAdvice(analyzer, module, 'answer 401'), signal) : openFinding(common);
      };
    }
  };
  for (const route of routeFiles(ctx)) {
    if (isTestPath(route.file) || isDeclarationFile(route.file)) continue;
    const before = [findings.length, subjects.length, judged.length, unknown.length];
    try { judge(route); } catch (error) {
      [findings.length, subjects.length, judged.length, unknown.length] = before;
      gaveUp.add(route.file);
      findings.push(unfollowedFinding(route.file, whyUnfollowed(error)));
    }
  }
  // what one of them may be rated depends on all the others: each held its place in the list until now
  const known = protection(judged);
  findings.forEach((f, i) => { if (f.report) findings[i] = f.report(known); });
  findings.push(...helperFindings(helperNotes, UNVERIFIED));

  const problems = [];
  const unparsed = [...new Set([...badFiles, ...project.unparsed])].sort();
  if (unparsed.length) problems.push(`could not parse ${unparsed.join(', ')}`);
  if (gaveUp.size) problems.push(`could not follow ${[...gaveUp].sort().join(', ')} to the end`);
  if (project.unread.size) problems.push(`could not read ${[...project.unread].sort().join(', ')}`);
  const note = couldNotTell(unknown, 'route handler');
  return { status: 'ran', degraded: problems.length > 0, reason: problems.length ? `degraded: ${[...problems, note].filter(Boolean).join('; ')}` : note, findings, subjects, evidence: {} };
}

export default { id, title, modes, requiredIn, applies, run };
