# server-action-auth

Finds Next.js server actions that change data without checking who is calling. A server action is a public endpoint: anyone can call it directly with any values, whether or not the page that uses it is behind a login.

Behavior spec: `docs/checks/server-action-auth.md`, which lists every write, sign-in check and verdict. Runs in `scan`, `deep` and `release` when the project uses Next.js.

## Results

| Result | Rule | Gate |
| --- | --- | --- |
| A write a signed-out caller can reach, with a second sign that strangers must not (see "Block, or decide" in the spec) | `nextjs-action-write-no-auth` (high, high) | blocks |
| A write anyone can reach, with no such sign | `nextjs-action-write-no-auth` (medium, medium) | listed; decide, then limit it |
| The same, in an action named for something that must work signed out, such as `requestPasswordReset` | `nextjs-action-write-no-auth` (medium, medium) | listed; its repair is to limit it |
| Could not decide | `nextjs-action-auth-unverified` (medium, low) | never blocks |

One item per action, with `subject` `action:<file>#<name>` and `key` `<ruleId>:<subject>`. The result also returns `subjects`: every action examined and its state.

## How it works

`index.mjs` lists the actions. `../_lib/auth-flow.mjs` walks each one statement by statement, follows calls into project files (`../_lib/resolve.mjs`), records writes and tracks whether a tested sign-in check stands in front of each one. Each file is read and parsed once per run. No project code is run.

## Supported syntax

`js`, `jsx`, `ts`, `tsx`, `mjs`, `cjs`, `mts`, `cts`, skipping type declarations and the files `isTestPath` (`../_lib/test-files.mjs`) calls tests. Actions written as functions, inline, wrapped, imported or re-exported. Relative imports, `@/`, `~/`, `tsconfig.json` and `jsconfig.json` `paths`, barrel files, repository packages and dynamic imports.

## What counts as a check

A check counts only if it really stops the request. A comparison counts only against a server secret: not the `Origin` or `Referer` header, not a public value such as the anon key, not an id the caller sent, not two values from the caller. `jwt.verify` with a callback guards only what the callback does after testing the error.

- A helper that answers later (an async function, which returns a "promise") has to be waited for: `await`, `return`, or `.then`/`.catch` that stops the request. `const session = auth(); if (!session)` checks nothing, because a promise is never empty. VSG knows the common sign-in helpers from packages are async; for another package function without `await` it says "could not verify".
- `redirect()`, `notFound()`, `forbidden()` and `unauthorized()` stop the request only when they are the framework's. A project function with one of these names counts for what its code does.
- A change in a `finally` block runs even when the check inside `try` threw.

## Public by design

Some actions have to work for someone who is not signed in. These are "could not verify", never a block, and only when every change in the action fits one shape:

- sign-up or sign-in: a password is hashed or a session is started, and the changes only add an account, session or token row (and may send mail). A change that sets a role is not covered;
- password reset or magic link: a token row is added and mail is sent;
- a row found by a secret token (unsubscribe, verify email);
- guest checkout: a payment session with no customer or user id from the caller;
- one row added to an inquiry, demo or quote request, early access or analytics table (by the table name), with mail only to a fixed address.

One insert into a table named like a public form (`waitlist`, `subscribers`, `newsletter`, `contact`, `leads`, `feedback`) is safe. One insert into `messages` is "could not verify" unless `publicTables` lists it.

## Ambiguous

VSG says "could not verify", never blocks and never stays silent, when it cannot follow something: an unreadable wrapper or helper, a check that does not stop every path, a user id used but never tested, a home-made cookie session, an invite token, a write picked at run time or too many steps away, a file it cannot follow to the end (the check is then degraded, other files are still judged), and a handler that passes only because of a name in `authHelpers`.

## Settings

- `publicTables`: tables that anonymous visitors may insert into.
- `authHelpers`: names of your sign-in helpers. A name is accepted only when the handler's file defines it, imports it from the project, or imports it from a package. Built-ins and response helpers (`json`, `String`, `redirect` and so on) are never accepted. A project function that VSG can read and that never looks up the caller is not counted, and is reported. When an action passes only because of this setting, the result is "could not verify" and names the helper.

## Limits

- Shows that a tested check exists, not that the record belongs to the signed-in user.
- Role checks are not judged. Reads of private data and file system writes are not writes. A write moved into an installed package VSG does not know is not seen.
- A package function with a known sign-in name is trusted.
- Writes through libraries VSG does not know are not seen. It reads the common database clients, key-value stores (Vercel KV, Upstash, Redis), Vercel Blob, Firestore, SQL through `execute` or `prepare`, and knex.
- A sign-up, reset or form action written in another shape is reported as medium when its name says what it is, and like any other write when not. A page-view counter (an `update` that adds one) is one example: it is listed to be decided and limited.
- The public shapes go by what the code does and, for forms, by the table name. A dangerous action written exactly like one of them is "could not verify" and does not block.
- Route handlers and Pages API routes are the `route-auth` check.
