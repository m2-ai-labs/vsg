# route-auth

Finds Next.js route handlers that change data, send mail or create charges without checking who is calling.

Behavior spec: `docs/checks/route-auth.md`. Runs in `scan`, `deep` and `release` when the project uses Next.js. The judgment is the same as `server-action-auth` (`../_lib/auth-flow.mjs`).

## Results

| Result | Rule | Gate |
| --- | --- | --- |
| A write a stranger can reach, with a second sign that strangers must not (privileged path, accounts, money, delete, protected table, protected neighbours) | `nextjs-route-write-no-auth` (high, high) | blocks |
| A write anyone can reach, with no such sign | `nextjs-route-write-no-auth` (medium, medium) | listed; decide, then limit it |
| The same, in a `POST` whose address ends in something that must work signed out, such as `/signup` | `nextjs-route-write-no-auth` (medium, medium) | listed; its repair is to limit it |
| Could not decide | `nextjs-route-unverified` (medium, low) | never blocks |

One item per handler, with `subject` `route:<file>#<METHOD>` (`ANY` for the Pages Router). The result also returns `subjects`: every handler examined and its state.

## Supported syntax

App Router `POST`, `PUT`, `PATCH`, `DELETE` and `GET`; Pages API default handlers with `req.method` branches; wrapped and re-exported handlers. A sign-in check, a webhook signature check or a secret header comparison counts, under the same rules as `server-action-auth`: an async check has to be awaited, and a denial helper counts for what it does. Public by purpose: an auth callback that exchanges a code, and a single insert into a table listed in `publicTables` (a name that only sounds public is "could not verify"). The other "public by design" shapes in the `server-action-auth` README are "could not verify" here too.

## Ambiguous

Unreadable wrappers and guards, a middleware that looks up the caller, rejects and covers the path, a write VSG cannot follow, a handler VSG cannot trace to a function, a file it cannot follow to the end (the check is then degraded), and the other cases in the spec.

## Limits

- Next.js only. It does not prove the record belongs to the caller.
- Role checks are not judged: any signed-in user passes an admin route.
- Reads of private data (even with a service-role key) and file system writes and deletes are not writes.
- A table is public when listed in `publicTables` (the list is trusted even for rows that set a role) or when its name is that of a form anyone may send: `waitlist`, `subscribers`, `newsletter`, `contact`, `leads`, `feedback`. The name `messages` is a question, not a pass.
- A write moved into an installed package VSG does not know is not seen.
- Test files are those of `isTestPath` (`../_lib/test-files.mjs`): `pages/api/ab.test.ts` is a route.
- Stripe webhook handlers are left to the `stripe-webhook` check.
- Routers mounted on one route (tRPC, Hono) are not traced from the router definition.
- AI model calls and other paid APIs are not counted as writes.
- A name in `authHelpers` is accepted only as a function of the project or of an imported package, never a built-in or response helper. A handler that passes only because of it is "could not verify".
- A route that signs the caller in and then compares `body.type` with a Stripe event name is judged here, not as a webhook.
- A route that takes only an event id from the request, fetches the event with `stripe.events.retrieve` and writes afterwards counts as checked, as in `stripe-webhook`. Fetching other Stripe objects (a checkout session) does not.
