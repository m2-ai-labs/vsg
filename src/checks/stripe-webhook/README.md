# stripe-webhook

Finds Stripe webhook handlers that accept events without proving they came from Stripe. The full rules are in `docs/checks/stripe-webhook.md`.

## What it finds

- A handler that acts on Stripe events and never verifies the signature.
- A signature check that does not protect: its failure is caught and ignored, it is in dead code or runs too late, a caller can skip it, or its answer is ignored.
- An async signature check (`constructEventAsync`, or a helper that wraps one) that nobody waits for with `await`.

## Supported syntax

JavaScript, TypeScript and JSX: Next.js App Router and Pages API routes, Deno and Supabase Edge Functions, Express, Hono and Fastify registrations (including `app.use('/path', fn)`, `router.route('/path').post(fn)` and `fastify.route({...})`), SvelteKit `+server` files, Nuxt `server/api` and `server/routes`, Astro endpoints, Remix `action`, Vercel `api/` functions, Firebase `onRequest` and Cloudflare Workers `export default { fetch }`. Calls are followed into the same file and into project files (relative paths, `@/`, `~/`, tsconfig `paths`, index files, re-exports, object and class methods, wrappers, and packages of the same repository named in their `package.json`), up to 3 files deep.

## Not a webhook

A handler that signs the caller in, stops when nobody is, and only then compares a value with an event name like `invoice.paid` is an ordinary app route, when nothing else points to Stripe.

## No webhook, and code VSG does not read

Stripe Checkout with a redirect needs no webhook. When all the server code is in shapes VSG reads and none receives Stripe events, the check ran cleanly; its reason says "Stripe is used; no webhook handler found". Server code in an unread shape gets one "could not verify" item instead. When a webhook was read, that item appears only for a visible second one (another signature check, another webhook secret name, or unread code that handles Stripe events). Neither is reduced coverage. Only a webhook handler that cannot be parsed or read is.

## Ambiguous ("could not verify", never blocks)

A verified and an unverified path side by side; a check behind an environment setting; data handed to code VSG cannot read; the event type trusted before fetching the object back; a check on an already parsed body; a hand-written signature check; an unparsable file.

## Limits

The order of statements is followed, but conditions are not solved: VSG does not know whether a setting is set in production. It does not check that the right secret or header is used. NestJS, tRPC, AWS Lambda, Netlify, Python, `addEventListener('fetch')` workers and `app.use` without a path are not read. Koa handlers are not judged as webhooks, and Koa and other languages are not recognized as unread code, so they get no question. A file nested too deeply to follow (for example one very long expression) is named, marked "could not verify" and reported as reduced coverage; other files are still judged. Test files and type declarations are not examined; a route folder that happens to be called `test` (`app/api/test/`) is examined. `express.json()` added in another file is not seen.

## Files

`project.mjs` finds handlers and follows imports, `resolve.mjs` resolves import paths, `flow.mjs` follows one handler and decides, `index.mjs` writes findings and subjects. `routeFiles` and `routeReader` are used by the inventory.
