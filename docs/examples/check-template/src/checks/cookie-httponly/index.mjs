// cookie-httponly: a sign-in cookie that page scripts can read (docs/checks/cookie-httponly.md).
// Reads source text and its syntax tree only. Nothing from the scanned project is imported or run.
import { CODE_FILE, dottedName, lineOf, parseSource, unwrap, walk } from '../_lib/js-ast.mjs';
import { projectFiles, readText } from '../_lib/source.mjs';

export const id = 'cookie-httponly';
export const title = 'Sign-in cookies are hidden from page scripts';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'cookie-httponly';
const UNVERIFIED = 'cookie-httponly-unverified';
const TEST_PATH = /(?:^|\/)(?:__tests__|__mocks__|tests?)\/|\.(?:test|spec)\.[^/]+$/;
const SIGN_IN_NAME = /^(?:__Host-|__Secure-)?(?:session(?:[_-]?(?:id|token))?|sid|auth(?:[_-]?token)?|access[_-]?token|refresh[_-]?token|jwt)$/i;

export function applies(ctx) {
  return ctx.detection.nextjs ? true : { applies: false, reason: 'the project does not use Next.js' };
}

/** The value of a property written by name in an object, or undefined. */
const property = (object, name) => object.properties.find((p) => p.type === 'ObjectProperty' && !p.computed && (p.key.name ?? p.key.value) === name)?.value;

/** 'safe', 'bad' or 'maybe' for the options of one cookie. Later properties win, as they do in JavaScript. */
function judge(options) {
  if (!options) return 'bad';
  const object = unwrap(options);
  if (object.type !== 'ObjectExpression') return 'maybe';
  let state = 'bad';
  for (const p of object.properties) {
    if (p.type === 'SpreadElement' || p.computed) state = 'maybe';
    else if ((p.key.name ?? p.key.value) === 'httpOnly') {
      const value = p.type === 'ObjectProperty' && p.value.type === 'BooleanLiteral' ? p.value.value : null;
      state = value === null ? 'maybe' : value ? 'safe' : 'bad';
    }
  }
  return state;
}

/** Every sign-in cookie set in one parsed file, in source order: [{ name, state, line }]. */
function cookiesIn(ast) {
  let fromNext = null; // the local name of `cookies` from next/headers
  const stores = new Set(); // variables that hold the cookie store
  const responses = new Set(); // variables that hold a NextResponse
  walk(ast, (node) => {
    if (node.type === 'ImportDeclaration' && node.source.value === 'next/headers') {
      for (const s of node.specifiers) if (s.imported?.name === 'cookies') fromNext = s.local.name;
    }
    if (node.type !== 'VariableDeclarator' || node.id.type !== 'Identifier') return;
    const init = unwrap(node.init);
    if (init?.type !== 'CallExpression' && init?.type !== 'NewExpression') return;
    const name = dottedName(init.callee) ?? '';
    if (fromNext && name === fromNext) stores.add(node.id.name);
    if (name === 'NextResponse' || name.startsWith('NextResponse.')) responses.add(node.id.name);
  });

  const isCookieStore = (node) => {
    const name = dottedName(node);
    if (!name) return false;
    if (stores.has(name) || (fromNext && name === `${fromNext}()`)) return true;
    return name.endsWith('.cookies') && responses.has(name.slice(0, -'.cookies'.length));
  };

  const found = [];
  walk(ast, (node) => {
    if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return;
    const callee = node.callee;
    if (callee.property?.name !== 'set' || !isCookieStore(callee.object)) return;
    // set(name, value, options) or set({ name, value, ...options })
    const [first, second, third] = node.arguments;
    const single = first?.type === 'ObjectExpression';
    const name = single ? property(first, 'name') : first;
    const value = single ? property(first, 'value') : second;
    if (name?.type !== 'StringLiteral' || !SIGN_IN_NAME.test(name.value)) return;
    const signingOut = value?.type === 'StringLiteral' && value.value === '';
    found.push({ name: name.value, state: signingOut ? 'safe' : judge(single ? first : third), line: lineOf(node), start: node.start });
  });
  return found.sort((a, b) => a.start - b.start);
}

function finding(file, subject, { name, state, line }) {
  const sure = state === 'bad';
  const rule = sure ? RULE : UNVERIFIED;
  return {
    category: 'code', tool: 'vsg', ruleId: rule, key: `${rule}:${subject}`, subject,
    severity: sure ? 'high' : 'medium', confidence: sure ? 'high' : 'low', unverified: !sure,
    cwe: ['CWE-1004'], location: { file, line },
    title: sure ? `Page scripts can read the sign-in cookie "${name}"` : `Could not verify: whether page scripts can read the sign-in cookie "${name}"`,
    description: sure
      ? `The cookie "${name}" is set without httpOnly: true.`
      : `The options of the cookie "${name}" are built somewhere VSG does not follow. Open them and confirm httpOnly is true.`,
    impact: 'If anyone gets a script to run on your site, it can copy this cookie and sign in as your user.',
    fix: `Set the cookie with { httpOnly: true, secure: true, sameSite: 'lax' }. If code in the browser needs to know who is signed in, ask the server instead of reading the cookie.`,
    verify: 'Sign in, open the browser developer tools, and check that the cookie shows the HttpOnly mark. Then rerun VSG.',
    evidence: `${file}:${line} cookie "${name}" set ${sure ? 'without httpOnly: true' : 'with options VSG cannot read'}`,
  };
}

export async function run(ctx) {
  const findings = [];
  const subjects = [];
  const unread = [];
  for (const file of [...projectFiles(ctx)].sort()) {
    if (!CODE_FILE.test(file) || TEST_PATH.test(file)) continue;
    const text = readText(ctx, file);
    if (text === null) { unread.push(file); continue; }
    if (!text.includes('cookies')) continue;
    const parsed = parseSource(text, file);
    if (!parsed) { unread.push(file); continue; }
    const used = new Map();
    for (const cookie of cookiesIn(parsed.ast)) {
      used.set(cookie.name, (used.get(cookie.name) ?? 0) + 1);
      const n = used.get(cookie.name);
      const subject = `cookie:${file}#${cookie.name}${n > 1 ? `:${n}` : ''}`;
      subjects.push({ id: subject, file, state: { safe: 'safe', bad: 'vulnerable', maybe: 'unverified' }[cookie.state] });
      if (cookie.state !== 'safe') findings.push(finding(file, subject, cookie));
    }
  }
  const reason = unread.length ? `degraded: could not read or parse ${unread.join(', ')}` : `checked ${subjects.length} sign-in cookie(s)`;
  return { status: 'ran', reason, findings, subjects, evidence: { cookies: subjects.length, unread } };
}
