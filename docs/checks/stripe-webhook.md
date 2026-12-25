# stripe-webhook: Stripe webhook that never verifies the signature

A Stripe webhook URL is public. Stripe signs each event, and the handler must verify that signature against the raw request body. A handler that skips this accepts forged events, so anyone can post a fake "payment succeeded" and unlock paid features.

Category `code`. Applies when the project uses Stripe (`ctx.detection.stripe`), with any framework.

## Which handlers are examined

- Next.js App Router: `app/**/route.{ts,tsx,js,jsx,mjs}` exporting `POST`, also under another name (`export { handler as POST }`), re-exported from another file, or wrapped (`withX(handler)`).
- Next.js Pages Router: `pages/api/**` with a default-exported handler.
- Supabase Edge Functions and other Deno handlers: `Deno.serve(...)`, and `serve(...)` under `supabase/functions/` or imported from a URL.
- Express, Hono and Fastify: a function passed to `post`, `all` or `on('POST', ...)` on an app or router object, with a path as the first argument; `app.use('/path', fn)`, `router.route('/path').post(fn)` and `fastify.route({ method, url, handler })`. This includes a Hono app served through a Next.js route.
- SvelteKit `+server` files, Nuxt `server/api` and `server/routes`, Astro endpoints, Remix `action`, Vercel `api/` functions, Firebase `onRequest` and Cloudflare Workers `export default { fetch }`.

Test files, by the shared rule in `src/checks/_lib/test-files.mjs`, and type declarations are never examined. A route under `app/api/test/` is a route and is examined. Imports of packages that live in the same repository (workspaces) are followed.

VSG follows each handler into the functions it calls, in this file and in project files (relative paths, `@/`, `~/`, tsconfig `paths`, index files and `export ... from`), up to 3 files deep.

## When a handler is a Stripe webhook

At least one of these is true for the code it reaches:

- it reads the `stripe-signature` header or calls a signature verification;
- it reads `<x>.data.object` from the request, or has a `Stripe.Event` type annotation;
- it compares an event type (`x.type`, a destructured `type`, `switch`, `[...].includes(x.type)`) with a Stripe event name: `<resource>.<action>` or `<resource>.<sub>.<action>` for any resource in Stripe's event list (`charge`, `checkout`, `customer`, `invoice`, `payment_intent`, `payment_method`, `setup_intent`, `subscription_schedule`, `payout`, `price`, `product`, `account`, `transfer`, `refund`, `dispute` and the rest), where the action is one Stripe uses (ends in `ed`, `paid`, `pending`, `processing`, `sent`, `upcoming`, `overdue`, `required`, `requires_action`, `will_end`, `will_be_due`, or is `*`). This signal is ignored when the handler reads another provider's signature header (Paddle, Svix, GitHub, Shopify and so on) and nothing else points to Stripe;
- its file or route path contains both `stripe` and `webhook`, and it reads the request body.

A signature verification is a call to `<x>.webhooks.constructEvent(...)`, `constructEventAsync(...)`, `<x>.webhooks.signature.verifyHeader(...)` (and its `Async` form), a destructured `constructEvent(...)`, or `parseThinEvent(...)` / `parseEventNotification(...)`.

A handler that signs the caller in, stops when nobody is, and only then compares a value with an event name is an ordinary app route, when nothing else points to Stripe.

A handler "acts on the request body" when it reads the event `type` or `data` from data taken straight from the request (`req.json()`, `JSON.parse(body)`, `req.body` and the like).

## Vulnerable: rule `stripe-webhook-no-signature`

Severity `high`, confidence `high`. One finding per handler, located at the handler.

1. The handler handles Stripe events and no verification is reached, including when it only parses the body and hands it to a function in another project file.
2. A verification exists but does not protect, and the handler then acts on the request body:
   - it is inside `try` and the `catch` block has no `return` or `throw`, including a catch block that parses the body as a fallback;
   - it is in dead code (after `return`, inside `if (false)`, in a function that is never called), or it runs after the body was already acted on;
   - it runs only when something in the request is present (`if (signature)`) and the other path acts on the body without it;
   - a helper reports success or failure and the caller ignores the answer;
   - the check is async (`constructEventAsync`, or a helper that wraps a check) and nothing waits for it with `await`, `return` or `.then`. The code carries on before the check has refused a forged event.

## Safe

1. Verification runs before the handler acts on the body, and a failure stops the request (it throws, or the catch returns or throws, or the caller tests the result of a helper that returns `false` or `null` on failure).
2. The handler takes only an id from the body, fetches the event, session, invoice or payment intent from Stripe (`stripe.events.retrieve(id)` and the like) and acts only on what Stripe returned.
3. A route that uses Stripe but acts on no events, such as one that creates a checkout session or looks up a session status.
4. A webhook route for another provider with no Stripe event handling.

## Ambiguous: rule `stripe-webhook-unverified`

1. One variable holds the verified event on one path and the parsed body on another (`if (secret && signature) verify else parse`, a ternary, a helper with two returns).
2. The verification runs only under an environment or configuration condition, or the catch block returns or throws only sometimes, and the other path acts on the body.
3. No verification is seen and the handler passes the request, body or signature to code VSG cannot read (a package, a missing file, a file too deep or unreadable), or is wrapped by a package function.
4. The handler reads only the event `type` from the body and then fetches the object back from Stripe.
5. The verification receives a body that a JSON parser already changed (`express.json()`), so it cannot work on real events.
6. The signature is computed by the project's own code (`createHmac`, `crypto.subtle`).
7. The file mentions Stripe and cannot be parsed.
8. The two "code VSG does not read" cases below.

## No webhook, and code VSG does not read

Many apps use Stripe Checkout with a redirect and have no webhook.

- When the server code is all in shapes VSG reads and none of it receives Stripe events, the check ran cleanly with no finding. Its reason says "Stripe is used; no webhook handler found".
- When the project has server code in a shape VSG does not read (NestJS controllers, AWS Lambda or Netlify functions, tRPC routers, fetch-event workers, `app.use` without a path that picks requests by URL or is named for Stripe, Python web apps), one "could not verify" finding says VSG saw Stripe but could not read where a webhook would be handled, and names the shapes it reads.
- When VSG did read a webhook handler, the same finding appears only if a second one is visibly there: a signature check in a file the handler does not use, a webhook secret with another name, or unread server code that handles Stripe events.

Neither finding blocks or counts as reduced coverage. The check is marked as reduced coverage (which makes the overall result INCOMPLETE) only when a file that is plainly a webhook handler, or code such a handler depends on, cannot be parsed or read. A project whose only Stripe package is the browser one gets none of this.

## Subjects

`route:<file>#POST` (App Router), `route:<file>#ANY` (Pages), `route:<file>#<handler name>` or `route:<file>#<METHOD> <path>` (Express, Hono, Fastify), `route:<file>#<handler name or serve>` (edge functions). Repeats get `:2`. Every examined handler is listed with its state, safe ones included. The finding key is `<rule>:<subject>`.

## Limits

No verification of the right secret, header or raw body beyond item 5 above. `express.json()` is seen only in the file that registers the route. NestJS, tRPC, AWS Lambda, Netlify, fetch-event workers, `app.use` without a path and Python handlers are not read. A file nested too deeply to follow (for example one very long expression) is reported as "could not verify" and as reduced coverage, and the other files are still judged. Koa handlers are not judged as webhooks. Server code in other shapes (Koa middleware, other languages) is not recognized as unread, so it gets no question. An unread second handler that shows none of the signs above is not mentioned. Code reached only through dynamic lookups (`handlers[event.type](...)` defined elsewhere) is not followed.

## Changed by the final review

This replaces anything above that says otherwise. A signature check that a setting, the environment or the request can skip fails open: it is `stripe-webhook-no-signature` and blocks.
