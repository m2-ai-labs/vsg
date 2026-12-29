// turnstile-server: a bot check (Turnstile, reCAPTCHA, hCaptcha) shown in a form but not verified on the server.
// Behavior spec: docs/checks/turnstile-server.md. Reads source text and syntax trees only.
import { CODE_FILE, lineOf, parseSource, unwrap, walk } from '../_lib/js-ast.mjs';
import { projectFor } from '../_lib/resolve.mjs';
import { projectFiles } from '../_lib/source.mjs';
import { leftOut, shown } from '../_lib/caller-flow.mjs';
import { callSide, judgeCall, verifyCalls } from './verify.mjs';

export const id = 'turnstile-server';
export const title = 'Bot checks in your forms are verified on the server';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'captcha-not-verified-on-server';
const UNVERIFIED = 'captcha-unverified';

const MARKUP = /\.(?:html?|vue|svelte|astro|ejs|pug|mdx|hbs|handlebars)$/i;
const SOURCE = (file) => (CODE_FILE.test(file) || MARKUP.test(file)) && !leftOut(file);
const NAMES = { turnstile: 'Cloudflare Turnstile', recaptcha: 'Google reCAPTCHA', hcaptcha: 'hCaptcha' };

const PACKAGES = [
  ['turnstile', /(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*|\bimport\s+)['"](?:@marsidev\/react-turnstile|react-turnstile|vue-turnstile|svelte-turnstile)['"]/],
  ['turnstile', /import\s*\{[^}]*\bTurnstile\b[^}]*\}\s*from\s*['"]next-turnstile['"]/],
  ['recaptcha', /(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*)['"]react-google-recaptcha(?:-v3)?['"]/],
  ['hcaptcha', /(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*)['"]@hcaptcha\/(?:react-hcaptcha|vue3-hcaptcha)['"]/],
];
const src = (host) => new RegExp(`\\bsrc\\s*[=:]\\s*\\{?\\s*["'\`](?:https?:)?//${host}`);
const element = (name) => new RegExp(`\\bclass(?:Name)?\\s*=\\s*\\{?\\s*["'\`][^"'\`\\n]*(?<![\\w-])${name}(?![\\w-])`);
const TAGS = [
  ['turnstile', src('challenges\\.cloudflare\\.com/turnstile')], ['turnstile', element('cf-turnstile')],
  ['recaptcha', src('(?:www\\.)?(?:google\\.com|recaptcha\\.net)/recaptcha')], ['recaptcha', element('g-recaptcha')],
  ['hcaptcha', src('(?:js\\.)?hcaptcha\\.com')], ['hcaptcha', element('h-captcha')],
  // the script address kept in a constant, and a class handed to a helper: className={cn('cf-turnstile', ...)}
  ['turnstile', /challenges\.cloudflare\.com\/turnstile\/v0\/api\.js/], ['recaptcha', /(?:google\.com|recaptcha\.net)\/recaptcha\/(?:api|enterprise)\.js/], ['hcaptcha', /hcaptcha\.com\/1\/api\.js/],
  ...['turnstile', 'recaptcha', 'hcaptcha'].map((p, i) => [p, new RegExp(`\\bclass(?:Name)?\\s*=\\s*\\{\\s*[\\w$.]+\\(\\s*["'\`](?:${['cf-turnstile', 'g-recaptcha', 'h-captcha'][i]})["'\`\\s]`)]),
];
// Pug writes a class as .cf-turnstile
const PUG = [['turnstile', /^\s*(?:[\w-]*[.#][\w-]*)*\.cf-turnstile\b/m], ['recaptcha', /^\s*(?:[\w-]*[.#][\w-]*)*\.g-recaptcha\b/m], ['hcaptcha', /^\s*(?:[\w-]*[.#][\w-]*)*\.h-captcha\b/m]];

const blank = (s) => s.replace(/[^\n]/g, ' ');
const stripped = new Map();
/** The text with its comments blanked out: nothing written in a comment counts. */
function uncommented(file, text) {
  const known = stripped.get(file);
  if (known?.text === text) return known.out;
  let out = text;
  if (!/turnstile|captcha|formspree|data-netlify/i.test(text)) return text;
  if (CODE_FILE.test(file)) {
    const comments = parseSource(text, file)?.ast.comments ?? [];
    for (const c of [...comments].reverse()) out = out.slice(0, c.start) + blank(out.slice(c.start, c.end)) + out.slice(c.end);
  } else {
    out = out.replace(/<!--[\s\S]*?-->|<%#[\s\S]*?%>|\{\{!--[\s\S]*?--\}\}|\/\*[\s\S]*?\*\//g, blank).replace(/^[ \t]*\/\/.*$/gm, blank);
  }
  stripped.set(file, { text, out });
  return out;
}

const cache = new WeakMap();

/** Where each provider's widget is shown: { found: Map provider -> { file, line }, files: Set, unread: [] }. */
function widgets(ctx) {
  if (!cache.has(ctx)) {
    const project = projectFor(ctx);
    const found = new Map();
    const files = new Set();
    const unread = [];
    for (const file of projectFiles(ctx)) {
      if (!SOURCE(file)) continue;
      const text = project.text(file);
      if (text === null) { unread.push(file); continue; }
      if (!/turnstile|captcha/i.test(text)) continue;
      const code = uncommented(file, text);
      for (const [provider, pattern] of [...PACKAGES, ...TAGS, ...(/\.pug$/i.test(file) ? PUG : [])]) {
        const hit = pattern.exec(code);
        if (!hit) continue;
        files.add(file);
        if (!found.has(provider)) found.set(provider, { file, line: text.slice(0, hit.index).split('\n').length });
      }
    }
    cache.set(ctx, { found, files, unread });
  }
  return cache.get(ctx);
}

export function applies(ctx) {
  const { found } = widgets(ctx);
  return found.size ? true : { applies: false, reason: 'this project shows no Turnstile, reCAPTCHA or hCaptcha widget' };
}

// ---- where code runs ----

const SERVER_PATH = /(?:^|\/)app\/(?:.*\/)?route\.[^/]+$|(?:^|\/)pages\/api\/|(?:^|\/)supabase\/functions\/|(?:^|\/)netlify\/(?:edge-)?functions\/|^(?:functions|api|server|netlify)\/|(?:^|\/)(?:server|backend|worker)\/|(?:^|\/)(?:middleware|proxy|server|worker)\.[cm]?[jt]s$|\.server\.[cm]?[jt]sx?$/;
const IMPORT_SOURCE = /(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*)['"]([^'"\n]+)['"]/g;

/** Returns side(file): 'server' or 'browser'. A shared helper runs where the files that import it run. */
function sides(project, files) {
  const importers = new Map();
  for (const file of files) {
    if (!CODE_FILE.test(file)) { continue; }
    for (const m of (project.text(file) ?? '').matchAll(IMPORT_SOURCE)) {
      const hit = project.resolve(file, m[1]);
      if (hit.file) importers.set(hit.file, [...(importers.get(hit.file) ?? []), file]);
    }
  }
  const own = (file) => {
    if (MARKUP.test(file)) return 'browser';
    const text = project.text(file) ?? '';
    if (/^\s*(?:(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/)\s*)*['"]use client['"]/.test(text)) return 'browser';
    if (/^\s*['"]use server['"]/m.test(text) || SERVER_PATH.test(file)) return 'server';
    if (/\buse(?:State|Effect|Ref|Callback)\s*\(|\bdocument\.|\bwindow\./.test(text)) return 'browser';
    return null;
  };
  const known = new Map();
  const side = (file, seen = new Set()) => {
    if (known.has(file)) return known.get(file);
    let result = own(file);
    if (!result) {
      seen.add(file);
      const from = (importers.get(file) ?? []).filter((f) => !seen.has(f)).map((f) => side(f, seen));
      result = from.length && from.every((s) => s === 'browser') ? 'browser' : 'server';
    }
    known.set(file, result);
    return result;
  };
  return { side, importers };
}

// ---- other places that may verify ----

const DELEGATES = [
  /\bauth\s*\.\s*(?:signUp|signInWithPassword|signInWithOtp|signInAnonymously|signInWithSSO|resetPasswordForEmail|resend)\s*\([\s\S]{0,600}?\bcaptchaToken\b/,
  /@formspree\/react|\bformspree\.io\/f\//,
  /@cloudflare\/pages-plugin-turnstile/,
  /\bcaptcha\s*\(\s*\{[\s\S]{0,200}?provider/,
];
// Netlify's built-in form check covers reCAPTCHA only
const NETLIFY_FORM = /\bdata-netlify(?:-recaptcha)?\s*=/;
const TOKENISH = /captcha|turnstile|g-recaptcha-response/i;

/** True when a form's data is sent to a backend that is not part of this project. */
function postsElsewhere(project, ctx, browserFiles) {
  const files = projectFiles(ctx);
  const code = files.filter((f) => SOURCE(f));
  for (const file of browserFiles) {
    const text = project.text(file) ?? '';
    if (!TOKENISH.test(text)) continue;
    if (/<form[^>]*\baction\s*=\s*\{?\s*["'`](?:https?:\/\/|\$\{)/i.test(text) || /<form[^>]*\baction\s*=\s*\{\s*(?:process\.env|import\.meta)/i.test(text)) return true;
    for (const m of text.matchAll(/\b(?:fetch|axios(?:\.post|\.put)?|ofetch|\$fetch|ky\.post)\s*\(\s*(?:(['"`])([^'"`]*)\1|([\w$.]+))([\s\S]{0,300})/g)) {
      const [, , literal, name, rest] = m;
      if (!/captcha|turnstile|token|formData|new FormData/i.test(rest) || !/captcha|turnstile/i.test(text)) continue;
      if (name !== undefined) {
        if (/process\.env|import\.meta|URL|ENDPOINT|API/i.test(name)) return true;
      } else if (/siteverify|recaptchaenterprise/.test(literal)) continue;
      else if (/^(?:https?:)?\/\//.test(literal) || literal.startsWith('${')) return true;
      else if (literal.startsWith('/api/')) {
        const path = literal.split(/[?#$]/)[0].replace(/\/$/, '');
        const tail = path.slice(1);
        const handled = code.some((f) => f.includes(`${tail}/route.`) || f.includes(`${tail}.`) || f.includes(`${tail}/index.`) || /\[[^\]]+\]/.test(f))
          || code.some((f) => !browserFiles.includes(f) && (project.text(f) ?? '').includes(path));
        if (!handled) return true;
      }
    }
    for (const m of text.matchAll(/\bfunctions\s*\.\s*invoke\s*\(\s*['"]([\w-]+)['"]/g)) if (!files.some((f) => f.includes(`supabase/functions/${m[1]}/`))) return true;
  }
  return false;
}

// ---- finding text ----

const SITEVERIFY = {
  turnstile: 'https://challenges.cloudflare.com/turnstile/v0/siteverify', recaptcha: 'https://www.google.com/recaptcha/api/siteverify', hcaptcha: 'https://api.hcaptcha.com/siteverify',
};
const IMPACT = 'A script can skip your form and send requests straight to your server, so the bot check stops nobody: expect spam, fake sign-ups and password guessing.';
const VERIFY = 'Send the form request yourself (for example with curl) with no check token or a made-up one: the server must refuse it and do nothing. Then run VSG again.';
const fixText = (provider) => `In the server code that receives the form, before doing anything else, send the token from the form together with your ${NAMES[provider]} secret key (kept in a server environment variable) to ${SITEVERIFY[provider]} with a POST request. Read the JSON answer and, when success is not true, stop and return an error.${provider === 'recaptcha' ? ' For reCAPTCHA v3 also require the score to be at least your threshold, for example 0.5.' : ''}`;

/** True when a call is handed the secret key. */
function sendsSecret(node) {
  let yes = false;
  walk(node, (n) => {
    const text = n.type === 'Identifier' ? n.name : n.type === 'StringLiteral' ? n.value : n.type === 'TemplateElement' ? n.value.raw : '';
    if (/secret/i.test(text)) yes = true;
    return !yes;
  });
  return yes;
}

// a check is there, and the request gets through anyway
const BROKEN_GATE = new Set(['ignored', 'open', 'object', 'late', 'swallowed', 'optional']);

const HOW = {
  ignored: (p) => `asks ${NAMES[p]} about the token but never acts on the answer, so every token is accepted.`,
  open: (p) => `asks ${NAMES[p]} about the token, but a failed answer does not stop the request: the work still happens.`,
  object: (p) => `asks ${NAMES[p]} about the token, then only tests that an answer came back. The answer is an object, so this is true even when the check failed.`,
  late: (p) => `asks ${NAMES[p]} about the token only after it has already saved or sent something, so a failed check comes too late.`,
  swallowed: (p) => `raises an error when ${NAMES[p]} rejects the token, but that error is caught and the request carries on.`,
  optional: (p) => `asks ${NAMES[p]} only when a token was sent. A request without one goes straight through.`,
};

const WHY = {
  none: (p, at) => `${shown(at.file)} shows a ${NAMES[p]} check, but no server code in this project sends the result to ${NAMES[p]} to be checked.`,
  ignored: (p, at) => `The server code in ${shown(at.file)} ${HOW[at.how](p)}`,
  browser: (p, at, secret) => `${shown(at.file)} asks ${NAMES[p]} about the token from the visitor's browser. Anyone can skip that step${secret ? ', and the secret key it needs is sent to every visitor' : ''}.`,
};
const DOUBT = {
  netlify: 'The form uses Netlify Forms, whose built-in bot check covers Google reCAPTCHA only, and no code in this project verifies this token.',
  external: 'The form appears to send the token to a server that is not part of this project, so VSG cannot see whether it is checked there.',
  helper: 'The token is handed to code VSG cannot read, so it cannot tell whether it is checked.',
  unconnected: 'There is code that verifies the token, but VSG cannot connect it to the code that handles the form.',
  echoed: 'The server sends the answer of the check back to the browser instead of acting on it. If a separate request then does the real work, that request is not protected.',
  unread: 'Part of the project could not be read, so VSG cannot say that the server never checks the token.',
  skips: 'The check is skipped when a setting (such as the secret key or a switch) is missing or off. VSG cannot tell how your live server is set up.',
  field: 'The server tests a field of the answer that does not say whether the check passed, so VSG cannot tell whether a failed check is refused.',
  hosted: 'This project uses a sign-in service (Clerk or Auth0) that runs its own bot protection, and this widget is on a sign-in or sign-up form. Your own server has no step where it could check this token.',
};

export async function run(ctx) {
  const project = projectFor(ctx);
  const { found, files: widgetFiles, unread } = widgets(ctx);
  const all = projectFiles(ctx).filter(SOURCE);
  const { side } = sides(project, all);
  const bad = new Set(unread);
  const texts = new Map(all.map((f) => [f, uncommented(f, project.text(f) ?? '')]));

  const hosted = all.some((f) => /['"]@(?:clerk|auth0)\//.test(texts.get(f))) || (ctx.detection?.packageJsons ?? []).some((p) => /"@(?:clerk|auth0)\//.test(JSON.stringify(p)));
  const delegated = all.some((f) => DELEGATES.some((d) => d.test(texts.get(f))));
  const netlify = all.some((f) => NETLIFY_FORM.test(texts.get(f)));

  // every verify call, on the server or in the browser
  const verified = { enforced: new Set(), ignored: new Map(), browser: new Map(), doubt: new Map(), secretSeen: new Set() };
  const calls = verifyCalls(project, all.filter((f) => CODE_FILE.test(f)), texts, bad);
  for (const call of calls) {
    const at = { file: call.module.file, line: lineOf(call.node) ?? 1 };
    if ((callSide(call) ?? side(call.module.file)) === 'browser') {
      if (!verified.browser.has(call.provider)) verified.browser.set(call.provider, at);
      if (sendsSecret(call.node)) verified.secretSeen.add(call.provider);
      continue;
    }
    const result = judgeCall(project, call, { files: all, texts, side });
    if (result === 'enforced') verified.enforced.add(call.provider);
    else if (BROKEN_GATE.has(result)) { if (!verified.ignored.has(call.provider)) verified.ignored.set(call.provider, { ...at, how: result }); }
    else if (!verified.doubt.has(call.provider)) verified.doubt.set(call.provider, result);
  }
  // Markup files have no syntax tree here: a verify address inside one runs in the browser.
  for (const file of all.filter((f) => MARKUP.test(f) && !f.endsWith('.astro'))) {
    for (const [provider, url] of Object.entries(SITEVERIFY)) {
      if (!texts.get(file).includes(url.replace(/^https:\/\//, ''))) continue;
      if (/secret/i.test(texts.get(file))) verified.secretSeen.add(provider);
      if (!verified.browser.has(provider)) verified.browser.set(provider, { file, line: 1 });
    }
  }
  // server-side code VSG has no syntax tree for (Astro pages) may verify too
  const unreadServer = all.some((f) => f.endsWith('.astro') && /siteverify/.test(texts.get(f)));

  const serverFiles = all.filter((f) => CODE_FILE.test(f) && side(f) === 'server');
  const browserFiles = all.filter((f) => side(f) === 'browser' || widgetFiles.has(f));
  const elsewhere = postsElsewhere(project, ctx, browserFiles);
  const handedOn = serverFiles.some((f) => /captcha|turnstile|human|\btoken\b/i.test(texts.get(f)) && passesToUnread(project, f));

  for (const file of project.unparsed) bad.add(file);
  for (const file of project.unread) bad.add(file);

  const findings = [];
  const subjects = [];
  for (const provider of [...found.keys()].sort()) {
    const widget = found.get(provider);
    const subject = `captcha:${provider}`;
    let state = 'safe';
    if (!verified.enforced.has(provider) && !delegated && !(netlify && provider === 'recaptcha')) {
      const doubt = verified.doubt.get(provider) ?? (handedOn ? 'helper' : unreadServer ? 'unconnected' : null);
      const ignored = verified.ignored.get(provider);
      let why = null;
      let at = widget;
      if (ignored && !handedOn) { why = 'ignored'; at = ignored; } else if (doubt) why = null;
      else if (hosted && /sign[-_]?(?:in|up)|useSign(?:In|Up)|loginWithRedirect/i.test(`${widget.file}\n${texts.get(widget.file) ?? ''}`)) why = null;
      else if (elsewhere) why = null;
      else if (bad.size) why = null;
      else if (verified.browser.has(provider)) { why = 'browser'; at = verified.browser.get(provider); } else if (!netlify) why = 'none';

      if (why) {
        state = 'vulnerable';
        findings.push({
          category: 'code', severity: 'medium', confidence: 'high', cwe: ['CWE-602'], ruleId: RULE, tool: 'vsg', subject, key: `${RULE}:${subject}`, location: at,
          title: `The ${NAMES[provider]} bot check is not enforced by your server.`,
          description: WHY[why](provider, at, verified.secretSeen.has(provider)), impact: IMPACT, fix: fixText(provider), verify: VERIFY,
          evidence: `${shown(at.file)}:${at.line} ${why === 'none' ? `shows the ${NAMES[provider]} widget` : 'verification call'}`,
        });
      } else {
        state = 'unverified';
        const signIn = hosted && !doubt && /sign[-_]?(?:in|up)|useSign(?:In|Up)|loginWithRedirect/i.test(`${widget.file}\n${texts.get(widget.file) ?? ''}`);
        const reason = doubt ?? (signIn ? 'hosted' : elsewhere ? 'external' : netlify ? 'netlify' : 'unread');
        findings.push({
          category: 'code', severity: 'medium', confidence: 'low', unverified: true, cwe: ['CWE-602'], ruleId: UNVERIFIED, tool: 'vsg', subject, key: `${UNVERIFIED}:${subject}`, location: widget,
          title: `Could not verify: the ${NAMES[provider]} bot check may not be enforced by your server.`,
          description: DOUBT[reason] ?? DOUBT.unread, impact: IMPACT,
          fix: reason === 'hosted' ? 'Turn on bot protection in the Clerk or Auth0 dashboard and remove your own widget from that form. If the form posts to your own server instead, check the token there.' : `Find the server code that receives the form and confirm it does this. ${fixText(provider)}`, verify: VERIFY,
          evidence: `${shown(widget.file)}:${widget.line} shows the ${NAMES[provider]} widget`,
        });
      }
    }
    subjects.push({ id: subject, file: widget.file, state });
  }

  const problems = [...bad].sort();
  return { status: 'ran', degraded: problems.length > 0, reason: problems.length ? `degraded: could not read or parse ${problems.map(shown).join(', ')}` : '', findings, subjects, evidence: {} };
}

const NOT_A_CHECK = /^(?:next(?:\/|$)|react|express$|zod$|h3$|nuxt|@remix-run\/|@sveltejs\/|hono(?:\/|$)|jsonwebtoken|jose|@auth\/|next-auth|@supabase\/|stripe|resend|next-turnstile)/;

/** True when server code gives the form token to a function from a package or a file VSG cannot read. */
function passesToUnread(project, file) {
  const text = project.text(file) ?? '';
  const imports = [...text.matchAll(/import\s*(?:\{([^}]*)\}|([\w$]+))\s*from\s*['"]([^'"]+)['"]/g), ...text.matchAll(/const\s*(?:\{([^}]*)\}|([\w$]+))\s*=\s*require\(\s*['"]([^'"]+)['"]/g)];
  for (const m of imports) {
    const [, named, fallback, source] = m;
    const hit = project.resolve(file, source);
    if (hit.file || NOT_A_CHECK.test(source)) continue;
    for (const name of (named ?? fallback).split(',').map((n) => n.trim().split(/\s+as\s+/).at(-1)).filter((n) => /^[\w$]+$/.test(n))) {
      const call = new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}(?:\\.\\w+)?\\s*\\(([^;\\n]{0,200})`).exec(text);
      if (!call || /siteverify/.test(call[1])) continue;
      if (/captcha|turnstile|recaptcha|human|botid/i.test(name) || /captcha|turnstile|cf-turnstile-response/i.test(call[1])) return true;
      if (/verify|assert|check|validate|guard|protect/i.test(name) && /\btoken\b/i.test(call[1])) return true;
    }
  }
  return false;
}

export default { id, title, modes, requiredIn, applies, run };
