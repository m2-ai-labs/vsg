// stripe-webhook: a Stripe webhook that never verifies the signature (docs/checks/stripe-webhook.md).
// Reads source text and its syntax tree only. Nothing from the scanned project is imported or run.
// project.mjs finds handlers and follows imports, flow.mjs follows one handler, resolve.mjs resolves import paths.
import { createAnalyzer } from '../_lib/auth-flow.mjs';
import { lineOf, unwrap } from '../_lib/js-ast.mjs';
import { projectFiles } from '../_lib/source.mjs';
import { EVENT_NAME, followHandler, judge } from './flow.mjs';
import { APP_ROUTE, findHandlers, HTTP_METHODS, loader, PAGES_ROUTE, skipped, TOO_DEEP } from './project.mjs';

export const id = 'stripe-webhook';
export const title = 'Stripe webhooks verify that each event really came from Stripe';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const NO_SIGNATURE = 'stripe-webhook-no-signature';
const UNVERIFIED = 'stripe-webhook-unverified';

// ---------------------------------------------------------------- finding text

const HOW = {
  app: 'In the webhook route, read the raw body with `const body = await request.text()` (not request.json()) and the header with `request.headers.get("stripe-signature")`.',
  pages: 'In this Pages Router handler, turn off body parsing with `export const config = { api: { bodyParser: false } }`, read the raw body (for example with `buffer(req)` from the micro package) and the header with `req.headers["stripe-signature"]`.',
  server: 'On the webhook route only, use `express.raw({ type: "application/json" })` instead of express.json() (with another framework, read the raw text of the body), so the handler gets the exact bytes Stripe sent, and read the `stripe-signature` header.',
  edge: 'In this edge function, read the raw body with `const body = await req.text()` (not req.json()) and the header with `req.headers.get("stripe-signature")`, and use `await stripe.webhooks.constructEventAsync(...)` in place of constructEvent.',
  context: 'In this route, read the raw body with `const body = await request.text()` (not request.json()) and the header with `request.headers.get("stripe-signature")`.',
  event: 'In this Nuxt server handler, read the raw body with `const body = await readRawBody(event)` (not readBody) and the header with `getHeader(event, "stripe-signature")`.',
};
const fixText = (kind) => `${HOW[kind]} Then call \`stripe.webhooks.constructEvent(body, signature, process.env.STRIPE_WEBHOOK_SECRET)\` inside try/catch and return status 400 when it throws. Run this on every request, with no environment or header condition around it. Only act on the event that call returns, and never fall back to parsing the body yourself.`;
const VERIFY = 'Send a POST with a made-up event and a wrong stripe-signature header to the URL on your own machine: it must answer 400 and change nothing. Then use `stripe trigger checkout.session.completed` with the Stripe CLI to confirm real test events still work, and rerun VSG.';
const IMPACT = 'A webhook URL is public. If events are not checked, anyone can post a fake "payment succeeded" message and unlock paid features without paying.';

const VULNERABLE_TEXT = {
  unawaited: {
    title: 'Anyone can fake a payment: this webhook does not wait for the Stripe signature check',
    description: 'The signature check answers later (it is async), and the code goes on without await, the word that makes it wait. A forged event is acted on before the check has refused it.',
    seen: 'an async signature check is called without await',
  },
  none: {
    title: 'Anyone can fake a payment: this Stripe webhook never checks the signature',
    description: 'This handler acts on Stripe events, but neither it nor the functions it calls verify the stripe-signature header.',
    seen: 'handles Stripe events, no signature verification call found',
  },
  swallowed: {
    title: 'Anyone can fake a payment: a failed Stripe signature check is ignored here',
    description: 'The handler calls the signature check inside try, but the catch block carries on. When the check fails, the code still acts on the event it read straight from the request body.',
    seen: 'a failed signature check is caught and ignored, then the event from the body is used',
  },
  bypass: {
    title: 'Anyone can fake a payment: the Stripe signature check does not protect this webhook',
    description: 'There is a signature check in the code, but it does not run before the event from the request body is used: it is never called on this path, it comes too late, or a caller can skip it.',
    seen: 'the event from the body is used on a path where no signature verification ran',
  },
};

const UNVERIFIED_TEXT = {
  skippable: {
    title: 'Could not verify: this Stripe webhook may be able to skip the signature check',
    description: 'The handler checks the Stripe signature on one path, but another path builds the event straight from the request body. Check by hand whether that second path can run in production.',
    seen: 'verification call plus a path that reads the event from the body',
  },
  conditional: {
    title: 'Could not verify: the Stripe signature check only runs under a condition',
    description: 'The signature check depends on a setting or environment value, and the event from the request body can be used without it. Check by hand that the condition is always true in production, or remove the condition.',
    seen: 'verification call behind a condition',
  },
  fetchback: {
    title: 'Could not verify: this Stripe webhook trusts the event type from the request',
    description: 'The handler fetches the object back from Stripe, which is good, but it still decides what to do from the unsigned event type. Check by hand that it acts only on the fetched object, for example that it checks payment_status before granting access.',
    seen: 'event type from the body, object fetched back from Stripe',
  },
  parsedbody: {
    title: 'Could not verify: the Stripe signature check receives an already parsed body',
    description: 'This route uses a JSON body parser, so the raw bytes Stripe signed are gone and constructEvent cannot succeed on req.body. Check by hand: real Stripe events are probably being rejected. Use express.raw() on this route.',
    seen: 'verification call on a body that a JSON parser already changed',
  },
  owncheck: {
    title: 'Could not verify: this Stripe webhook checks the signature with its own code',
    description: 'Instead of stripe.webhooks.constructEvent, this handler computes a signature itself. VSG cannot tell whether that is done correctly. Replace it with constructEvent, or check by hand that a wrong signature is always rejected.',
    seen: 'a hand-written signature check',
  },
  hidden: {
    title: 'Could not verify: the Stripe signature check may happen in code VSG cannot read',
    description: 'There is no signature check VSG could see. The handler hands the request, body or signature to imported code that VSG could not find or could not follow. Open that code and confirm it calls stripe.webhooks.constructEvent and rejects bad signatures.',
    seen: 'no verification call seen; request data goes to imported code',
  },
  unreadable: {
    title: 'Could not verify: VSG could not read the code this Stripe webhook depends on',
    description: 'There is no signature check VSG could see, and a file this handler relies on could not be read or parsed. Open that file and confirm it calls stripe.webhooks.constructEvent and rejects bad signatures.',
    seen: 'a needed file was not readable',
  },
  toobig: {
    title: 'Could not verify: this Stripe webhook is too large to follow completely',
    description: 'VSG stopped before reaching the end of the code behind this handler. Confirm by hand that it calls stripe.webhooks.constructEvent and rejects bad signatures.',
    seen: 'analysis limit reached',
  },
  toodeep: {
    title: 'Could not verify: VSG cannot follow this file, which is too deeply nested',
    description: 'One part of this file, or of code it calls, is nested too deeply for VSG to follow (for example one very long expression), so it was not checked. If it receives Stripe events, confirm by hand that it calls stripe.webhooks.constructEvent and rejects bad signatures.',
    seen: 'too deeply nested to follow',
  },
  unparsed: {
    title: 'Could not verify: VSG could not parse this file that mentions Stripe',
    description: 'The file has syntax VSG could not parse, so it was not checked. If it receives Stripe events, confirm by hand that it calls stripe.webhooks.constructEvent and rejects bad signatures.',
    seen: 'file could not be parsed',
  },
};

function finding({ file, kind, method, subject, line }, state, why) {
  const sure = state === 'vulnerable';
  const rule = sure ? NO_SIGNATURE : UNVERIFIED;
  const { seen, ...text } = (sure ? VULNERABLE_TEXT : UNVERIFIED_TEXT)[why];
  return {
    category: 'code', tool: 'vsg', ruleId: rule, key: `${rule}:${subject}`, subject,
    severity: sure ? 'high' : 'medium', confidence: sure ? 'high' : 'low', unverified: !sure,
    cwe: ['CWE-345'], location: { file, line }, ...text,
    impact: IMPACT, fix: fixText(kind), verify: VERIFY,
    evidence: `${file}:${line} ${method} handler: ${seen}`,
  };
}

// ---------------------------------------------------------------- route listing (used by the inventory)


/** Every App Router route file and Pages API file, sorted: [{ file, isPages }]. Test files are not filtered here. */
export function routeFiles(ctx) {
  return [...projectFiles(ctx)].sort().flatMap((file) => (APP_ROUTE.test(file) ? [{ file, isPages: false }]
    : PAGES_ROUTE.test(file) ? [{ file, isPages: true }] : []));
}

/**
 * Returns read(file, isPages) -> { unparsed, unresolved, handlers: [{ method, line }], modules: [{ file, ast }] }.
 * handlers are the exported HTTP methods (ANY for a Pages API file), following re-exports inside the project. modules are the route
 * file and the files its handlers are taken from. unresolved is true when an `export * from` points somewhere VSG cannot read.
 */
export function routeReader(ctx) {
  const project = loader(ctx);
  return (file, isPages) => {
    const { mod } = project.load(file);
    if (!mod) return { unparsed: true, unresolved: false, handlers: [], modules: [] };
    const modules = new Map([[file, mod.ast]]);
    const handlers = new Map();
    let unresolved = false;
    const follow = (from, source) => {
      const target = project.resolve(from, source);
      const next = target ? project.load(target).mod : null;
      if (next) modules.set(target, next.ast);
      return next ? { target, next } : null;
    };
    const lineFor = (m, entry) => entry.line ?? lineOf(entry.node ?? m.bindings.get(entry.local)) ?? 1;
    const seen = new Set();
    const visit = (current, m) => {
      seen.add(current);
      for (const [name, entry] of m.exports) {
        if (!(isPages ? name === 'default' : HTTP_METHODS.includes(name))) continue;
        const method = isPages ? 'ANY' : name;
        if (!handlers.has(method)) handlers.set(method, current === file ? lineFor(m, entry) : 1);
        const link = entry.source ? entry : m.bindings.has(entry.local) ? null : m.imports.get(entry.local);
        if (link) follow(current, link.source);
      }
      for (const source of isPages ? [] : m.stars) {
        const hit = follow(current, source);
        if (!hit) unresolved = true;
        else if (!seen.has(hit.target)) visit(hit.target, hit.next);
      }
    };
    visit(file, mod);
    return {
      unparsed: false, unresolved,
      handlers: [...handlers].sort(([a], [b]) => (a < b ? -1 : 1)).map(([method, line]) => ({ method, line })),
      modules: [...modules].map(([f, ast]) => ({ file: f, ast })),
    };
  };
}

// ---------------------------------------------------------------- the check

// ---------------------------------------------------------------- what VSG could not look at

const READS = 'VSG reads webhook handlers in Next.js, SvelteKit, Nuxt, Astro, Remix, Express, Hono, Fastify, Vercel functions, Firebase functions, Cloudflare Workers, Supabase Edge Functions and Deno';

const NOT_READ = 'It does not read NestJS controllers, AWS Lambda or Netlify functions, tRPC routers, service-worker style fetch events, app.use without a path, or Python';

const SCRIPT = /\.(?:[cm]?[jt]s|[jt]sx)$/;
const PYTHON = /\.py$/;
const LAMBDA_EXPORT = /\bexports\.handler\s*=|\bexport\s+(?:const|(?:async\s+)?function)\s+handler\b/;
const LAMBDA_SIGN = /aws-lambda|@netlify\/functions|APIGatewayProxy|\bhandler\b[^\n]*(?:\(|=)\s*(?:async\s*)?(?:function\s*)?\(?\s*event\b/;

/**
 * Server code VSG cannot take a webhook handler from. `routes` is false for a file VSG already took a handler from, where a
 * `handler` export is that handler and not a second one.
 */
const UNREAD_SHAPES = [
  (file, text) => SCRIPT.test(file) && /@Controller\s*\(/.test(text) && /@Post\s*\(/.test(text),
  (file, text, routes) => routes && SCRIPT.test(file) && LAMBDA_EXPORT.test(text) && (LAMBDA_SIGN.test(text) || /(?:^|\/)(?:netlify|lambdas?)\//.test(file)),
  (file) => SCRIPT.test(file) && /(?:^|\/)netlify\/(?:edge-)?functions\//.test(file),
  (file, text) => SCRIPT.test(file) && /\binitTRPC\b/.test(text),
  // a Worker written as an event listener; a browser's service worker caches pages and is not server code
  (file, text) => SCRIPT.test(file) && /addEventListener\s*\(\s*['"]fetch['"]/.test(text) && /respondWith/.test(text)
    && !/\bcaches\.|\bskipWaiting\b/.test(text) && !/(?:^|\/)public\/|(?:^|\/)(?:sw|service-?worker)\.[^/]+$/i.test(file),
  // app.use(fn) with no path that picks requests by their URL, or is named or written for Stripe
  (file, text) => SCRIPT.test(file) && (/\b(?:app|router|server)\.use\s*\(\s*\w*(?:stripe|webhook)\w*\s*\)/i.test(text)
    || (/\b(?:app|router|server)\.use\s*\(\s*(?:async\s*)?(?:function\b[^(]*)?\(?\s*_?(?:req|request|ctx)\b/.test(text)
      && /\b(?:req|request|ctx)\.(?:url|path|originalUrl)\s*(?:===|==|\.startsWith|\.includes|\.match)|stripe-signature|constructEvent/.test(text))),
  (file, text) => PYTHON.test(file) && /^\s*(?:from|import)\s+(?:flask|fastapi|django|starlette|aiohttp|bottle|tornado|sanic)\b|def\s+lambda_handler\b/m.test(text),
];

const VERIFY_CALL = /\.webhooks\.constructEvent(?:Async)?\s*\(|\bWebhook\.construct_event\s*\(/;
const SIGNATURE_SIGN = /stripe-signature|HTTP_STRIPE_SIGNATURE|constructEvent|construct_event|checkout\.session\.|payment_intent\.|invoice\.paid|customer\.subscription\./i;
const SECRET_NAMES = /\bSTRIPE_[A-Z0-9_]*(?:WEBHOOK|ENDPOINT|SIGNING)[A-Z0-9_]*SECRET[A-Z0-9_]*|\bSTRIPE_[A-Z0-9_]*SECRET[A-Z0-9_]*WEBHOOK[A-Z0-9_]*/g;

/** The handler files and the project files they import, three files deep: the code VSG had in view. */
function reachedFiles(project, handlers) {
  const reached = new Set(handlers.flatMap((h) => [h.file, h.fn?.file ?? h.file]));
  let edge = [...reached];
  for (let depth = 0; depth < 3; depth += 1) {
    const next = [];
    for (const file of edge) {
      const { mod } = project.load(file);
      for (const source of mod ? [...[...mod.imports.values(), ...mod.exports.values()].flatMap((i) => (i.source ? [i.source] : [])), ...mod.stars] : []) {
        const target = project.resolve(file, source);
        if (target && !reached.has(target)) { reached.add(target); next.push(target); }
      }
    }
    edge = next;
  }
  return reached;
}

/**
 * Files that show a place for a webhook that VSG did not read. With a webhook handler already found, only a visible second one counts:
 * another signature check, another webhook secret, or unread server code that handles Stripe events.
 */
function unreadFiles(project, handlers, found) {
  const reached = reachedFiles(project, handlers);
  const handlerFiles = new Set(handlers.map((h) => h.file));
  const secretsOf = (file) => project.textOf(file)?.match(SECRET_NAMES) ?? [];
  const known = new Set([...reached].flatMap(secretsOf));
  return [...project.files].sort().filter((file) => {
    if (!(SCRIPT.test(file) || PYTHON.test(file)) || skipped(file)) return false;
    const text = project.textOf(file);
    if (text === null) return false;
    const shaped = UNREAD_SHAPES.some((shape) => shape(file, text, !handlerFiles.has(file)));
    if (shaped && (!found || SIGNATURE_SIGN.test(text))) return true;
    if (reached.has(file)) return false;
    if (VERIFY_CALL.test(text)) return true;
    const secrets = found ? secretsOf(file) : [];
    // a file that only lists settings names the known secret next to the others
    return secrets.length > 0 && secrets.every((name) => !known.has(name));
  });
}

/** A project with only Stripe's browser library has no server code that could receive a webhook. */
function usesStripeServer(ctx, project) {
  const manifests = (ctx.detection.packageJsons ?? []).map((p) => project.textOf(p) ?? '');
  return manifests.some((t) => /"stripe"\s*:/.test(t)) || !manifests.some((t) => /"@stripe\//.test(t))
    || [...project.files].some((f) => PYTHON.test(f) && /^\s*(?:import|from)\s+stripe\b/m.test(project.textOf(f) ?? ''));
}

function unseenFinding(files, second) {
  const subject = 'webhook:handlers';
  return {
    category: 'code', tool: 'vsg', ruleId: UNVERIFIED, key: `${UNVERIFIED}:${subject}`, subject,
    severity: 'medium', confidence: 'low', unverified: true, cwe: ['CWE-345'], location: { file: files[0] },
    title: second ? 'Could not verify: VSG could not read what looks like a second Stripe webhook handler'
      : 'Could not verify: this project uses Stripe, but VSG could not read where a webhook would be handled',
    description: `${second ? 'VSG checked the webhook handler it could read, but not the code in' : 'VSG saw Stripe, but could not follow the server code in'} ${files.slice(0, 3).join(', ')}. A webhook is the address Stripe calls to say that a payment happened. ${READS}. ${NOT_READ}.`,
    impact: IMPACT,
    fix: 'If that code receives Stripe events, confirm it calls stripe.webhooks.constructEvent on the raw request body and rejects a bad signature. If it does not receive them, there is nothing to fix here.',
    verify: VERIFY,
    evidence: `Stripe is used; unread server code in ${files[0]}`,
  };
}

/** A file VSG could not parse that is clearly meant to receive Stripe events. */
const plainlyWebhook = (file, text) => SIGNATURE_SIGN.test(text) || text.match(SECRET_NAMES) !== null || /webhook/i.test(file);

// ---------------------------------------------------------------- signed-in app routes

const analyzers = new WeakMap();

/** True when every place the handler compares a value with a Stripe event name comes after a sign-in check that stops the request. */
export function checksCallerFirst(ctx, handler) {
  if (!handler.fn) return false;
  if (!analyzers.has(ctx)) analyzers.set(ctx, createAnalyzer(ctx));
  const analyzer = analyzers.get(ctx);
  const module = analyzer.project.load(handler.fn.file);
  if (!module) return false;
  const eventName = (n) => { const u = unwrap(n); return u?.type === 'StringLiteral' && EVENT_NAME.test(u.value); };
  const { watched } = analyzer.analyze(handler.fn.node, module, { watch: eventName });
  return watched.length > 0 && watched.every((st) => st.level === 2);
}

export function applies(ctx) {
  return ctx.detection.stripe ? true : { applies: false, reason: 'the project does not use Stripe' };
}

export async function run(ctx) {
  const project = loader(ctx);
  const { handlers, unparsed } = findHandlers(project, { frameworks: true });
  const findings = [];
  const subjects = [];
  const notes = new Set(); // files that could not be read or parsed
  const broken = new Set(); // those of them that belong to a webhook handler: the only reduced coverage
  let found = 0; // handlers that receive Stripe events
  const tooDeep = new Set();
  const deep = ({ file, kind, method, subject, line }) => {
    tooDeep.add(file);
    subjects.push({ id: subject, file, state: 'unverified' });
    findings.push(finding({ file, kind, method, subject, line }, 'unverified', 'toodeep'));
  };
  for (const handler of handlers) {
    let facts;
    // one handler that cannot be followed must not stop the others from being judged
    try {
      facts = followHandler(project, handler);
      if (facts.eventCompare) facts.signedIn = checksCallerFirst(ctx, handler);
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      deep(handler);
      continue;
    }
    if (facts.unreadable) notes.add(facts.unreadable);
    const { state, why } = judge(handler, facts);
    const receives = state !== 'safe' || facts.verified || facts.sigRead || facts.dataObject || facts.stripeType
      || (facts.eventCompare && !facts.otherProvider && !facts.signedIn);
    if (receives) found += 1;
    if (receives && facts.unreadable) broken.add(facts.unreadable);
    subjects.push({ id: handler.subject, file: handler.file, state });
    if (state !== 'safe') findings.push(finding(handler, state, why));
  }
  for (const { file, kind, text, deep: nested } of unparsed) {
    const method = kind === 'pages' ? 'ANY' : 'POST';
    const subject = `route:${file}#${method}`;
    if (nested) { deep({ file, kind, method, subject, line: 1 }); continue; }
    notes.add(file);
    if (text === null || !/stripe/i.test(text)) continue;
    if (plainlyWebhook(file, text)) broken.add(file);
    subjects.push({ id: subject, file, state: 'unverified' });
    findings.push(finding({ file, kind, method, subject, line: 1 }, 'unverified', 'unparsed'));
  }
  // server code VSG does not read is a question to answer by hand, not reduced coverage
  const unread = usesStripeServer(ctx, project) ? unreadFiles(project, handlers, found > 0) : [];
  const reported = new Set(findings.map((f) => f.location.file));
  const unseen = unread.filter((file) => !reported.has(file));
  if (unseen.length) {
    subjects.push({ id: 'webhook:handlers', file: unseen[0], state: 'unverified' });
    findings.push(unseenFinding(unseen, found > 0));
  }
  subjects.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const said = [
    ...(notes.size ? [`could not read or parse ${[...notes].sort().join(', ')}`] : []),
    ...(tooDeep.size ? [`could not follow ${[...tooDeep].sort().join(', ')}: ${TOO_DEEP}`] : []),
    ...(!found && !findings.length && usesStripeServer(ctx, project) ? ['Stripe is used; no webhook handler found'] : []),
    `checked ${handlers.length} request handler(s)`,
  ].join('; ');
  const reason = broken.size || tooDeep.size ? `degraded: ${said}` : said;
  return { status: 'ran', degraded: broken.size > 0 || tooDeep.size > 0, reason, findings, subjects, evidence: { handlers: handlers.length, webhookHandlers: found, summary: said, unread: [...notes, ...tooDeep].sort() } };
}
