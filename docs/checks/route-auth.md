# route-auth: route handlers that change data without a sign-in check

A Next.js route handler is a public URL. One that writes to the database, calls a paid service or sends email without first checking who is calling can be used by anyone on the internet. This is the route-handler twin of `server-action-auth`. What a write is, what a sign-in check is, what "tested" means, which calls are followed and what `config.authHelpers` does are all defined in `server-action-auth.md`.

Category `code`. Applies when the project uses Next.js.

## Candidates

- App Router: `app/**/route.{ts,tsx,js,jsx,mjs}` (also under `src/`), each exported `POST`, `PUT`, `PATCH`, `DELETE` or `GET`, including re-exports from other files. A `GET` can only be reported when it writes.
- Pages Router: `pages/api/**` (also under `src/`), the default-exported handler. `req.method` branches are judged one by one.
- Ready-made handlers that hold no project function (`export const { GET, POST } = handlers`) are not judged.
- A `POST` or Pages handler that handles Stripe events, in a project that uses Stripe, belongs to the `stripe-webhook` check and is not listed here.

The rules of `server-action-auth.md` apply here too: a check counts only when it is awaited, a denial helper counts for what it does, and a handler that passes only because of `authHelpers` is "could not verify".

A handler is **checked** when, on every path to every write, one of these has been tested first: a sign-in check, a webhook signature verification (`constructEvent`, `verifyHeader`, `timingSafeEqual`, an HMAC comparison, `Webhook(...).verify`, a verifying wrapper such as `verifySignatureAppRouter`), or a comparison of a header or bearer token with a server secret. What counts as a secret, and what is not a check (the `Origin` header, a public key, an id the caller sent), is in `server-action-auth.md`.

Also followed: a function handed to a wrapper and called there (a timing or logging helper), counted from the file it was written in; a branch that needs a parameter the call leaves out or writes as false does not run (`requireUser()` against `if (req && mutation)`); and the value of the `Authorization` or `x-api-key` header, also when a small helper reads it, looked up in what the server stored, where no match is refused.

## Vulnerable: rule `nextjs-route-write-no-auth`

One finding per handler, located at the handler. It is `high` and blocks only with a second sign ("Block, or decide" in `server-action-auth.md`); otherwise it is `medium` and says to decide and to limit. Subject `route:<file>#<METHOD>` (`ANY` for Pages), key `<rule>:<subject>`. For `POST` and Pages handlers, a last part of the address that says it must work for somebody who is not signed in (asking for a password reset, sign-up, sign-in, a waiting list, a newsletter or contact form) lowers the finding to `medium` with confidence `medium`: it then says that this works for anyone, and its repair is to limit it, never to ask for a sign-in. The list is in `src/checks/_lib/signed-out.mjs` and goes by the whole name.

1. A candidate handler that writes and has no sign-in check, signature verification or secret comparison before the write.
2. The sign-in call is present but its result is never tested.
3. A wrapper VSG can read does not check the caller, and neither does the handler.

## Safe

1. A checked handler, as defined above.
2. A handler with no write.
3. A file covered by `middleware.ts` is not treated as safe by that alone (see Ambiguous 2).
4. Public by purpose: an auth callback that exchanges a code, and a handler whose only write is one insert into a table listed in `publicTables` or named like a form anyone may send (waitlist, subscribers, newsletter, contact, leads, feedback). A table named messages is "could not verify", as are the other "public by design" shapes of `server-action-auth`.
5. An Auth.js `auth(async (req) => ...)` handler that tests `req.auth`.
6. A handler that only acts on an event it fetched back from Stripe: the one thing it takes from the request is the event id, which it passes to `stripe.events.retrieve` with the server key, and every write comes after that awaited call. Stripe rejects an unknown id and returns its own data. A write that comes first, or that uses anything else from the request (body, query string, headers, cookies), is judged as usual.
7. A handler that signs the caller in before comparing `body.type` with a Stripe event name is an ordinary route and is judged here.

## Ambiguous: rule `nextjs-route-unverified`

1. The handler writes after calling something VSG cannot read whose name suggests a check (`auth`, `guard`, `protect`, `verify`, `require`, `ensure`, `check`, `session`, `validate`, `secure`, `authorize`).
2. The handler writes with no check of its own, and `middleware.{ts,js}` or `proxy.{ts,js}` looks up the caller, has a path that rejects or redirects, and covers the route. Ready-made guards (`next-auth/middleware`, Auth.js `auth`, Clerk `auth.protect()`, AuthKit) count as both. A middleware that only reads a cookie or sets a header changes nothing. Coverage: the `matcher` must include the route; then `startsWith` and `createRouteMatcher` path tests narrow it, where a negated test or a path anyone must reach (`/login`, `/auth`, `/api/public`) is an exemption. A middleware that imports a project file VSG cannot read also counts.
3. The handler comes from a wrapper or package VSG cannot resolve (not reported for `GET`, or for ready-made handlers from known auth and job packages).
4. The write happens only inside a function VSG cannot follow, or is picked while the code runs.
5. Any other ambiguous case of `server-action-auth` (items 1, 3 and 5 to 11).
6. A handler VSG cannot trace to a function: a member or factory export it cannot read, or a CommonJS export in an unknown shape (`GET` excepted for unreadable wrappers).
7. A file VSG cannot follow to the end (a very long or deeply nested expression): one item for the file, the check is reported as degraded, and every other file is still judged.

## Subjects

Every handler examined is listed in the result with state `safe`, `vulnerable` or `unverified`.

## Limits

Next.js only. Shows that a tested check exists, not that the record belongs to the caller: that is the expert review's job. Not judged: role checks (any signed-in user passes an admin route); reads of private data, even with a service-role key; file system writes and deletes; a write moved into an installed package VSG does not know; an unreadable wrapper on a `GET`. A table is public only by `publicTables`, which is then trusted even for rows that set a role; the table name alone never makes a write safe. A secret comparison with an empty fallback (`?? ''`) is accepted. Server `getSession()` is accepted although Supabase advises `getUser()`. Writes inside tRPC routers, Hono apps or other frameworks mounted on one route are not traced from the router definition. Paid calls other than Stripe (for example AI model calls) are not counted as writes. Custom session schemes are reported as "could not verify" at best.
