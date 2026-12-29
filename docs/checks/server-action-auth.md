# server-action-auth: server action that writes data with no sign-in check

A Next.js server action is a public POST endpoint. Anyone can call it directly with any arguments, whether or not the page that uses it is behind a login. An action that writes data without first checking who is calling lets strangers change or delete data.

Category `code`. Applies when the project uses Next.js (`ctx.detection.nextjs`). Files: `js`, `jsx`, `ts`, `tsx`, `mjs`, `cjs`, `mts`, `cts` outside test files (`isTestPath` in `src/checks/_lib/test-files.mjs`, the rule all checks share) and type declarations.

The judgment below is shared with `route-auth` (`src/checks/_lib/auth-flow.mjs`).

## Terms

**Server action.** One of:

- an exported async function (declaration, or a `const` holding an async arrow or function expression) in a module whose first statement is the `'use server'` directive;
- any function whose own body starts with `'use server'` (an inline action);
- any other export of a `'use server'` module that holds a function: built by a wrapper (`export const save = withAuth(async () => {})`, `actionClient.action(...)`, `createSafeAction(schema, handler)`), imported and exported again, or re-exported (`export { x } from`, `export * from`).

**Project imports.** Relative paths, the `@/` and `~/` aliases, `paths` and `baseUrl` from the nearest `tsconfig.json` or `jsconfig.json` (with relative `extends`), and packages that live in the same repository. A name is followed through at most 3 re-exporting files.

**Followed calls.** Calls to functions in the same file and in project files are read as part of the action: up to 5 files away and 8 calls deep, including project objects and classes, `await import(...)`, functions passed as arguments, and callbacks (`.map`, `Promise.all`, `$transaction`, `startTransition`).

**Write.** Any of these, in the action or in a followed call:

- Supabase: `.insert`, `.update`, `.upsert`, `.delete` on a `.from()` query (also one saved in a variable); `.rpc()`; storage `upload`, `uploadToSignedUrl`, `update`, `remove`, `move`, `copy`, `createSignedUploadUrl` and bucket changes; `auth.admin.*` other than `get*` and `list*`.
- Prisma: model `create`, `createMany`, `createManyAndReturn`, `update`, `updateMany`, `upsert`, `delete`, `deleteMany` on `prisma`, `db`, a client VSG can trace to Prisma, or a transaction client; `$executeRaw` and `$queryRaw` (and `Unsafe` forms) whose text changes data.
- Drizzle: `insert`, `update`, `delete` on `db`, a transaction client, or in the `.values`, `.set`, `.where` shape. A `Map`, `Set` or similar named `db` is not a database.
- MongoDB and Mongoose: `insertOne`, `insertMany`, `updateOne`, `updateMany`, `deleteOne`, `deleteMany`, `replaceOne`, `findOneAndUpdate`, `findOneAndDelete`, `findOneAndReplace`, `findByIdAndUpdate`, `findByIdAndDelete`, `findByIdAndRemove`, `bulkWrite`, `Model.create` on an imported model, `.save()` on a new or loaded document.
- Kysely: `insertInto`, `updateTable`, `deleteFrom`, `replaceInto`.
- Key-value stores (Vercel KV, Upstash, Redis): `set`, `del` and the other changing calls (a cache entry with an expiry time is only "could not verify"). Vercel Blob `put`, `del`, `copy`. Firestore `set`, `update`, `delete`, `add`. SQL through `better-sqlite3` `prepare(...).run()` or `execute({ sql })`. knex.
- SQL text that starts with `insert`, `update`, `delete`, `truncate`, `drop` or `alter`, in an `sql` tagged template or a `query`, `execute`, `run`, `exec` or `unsafe` call.
- Email and SMS (`emails.send`, `batch.send`, `sendMail`, `sendEmail`, SendGrid, Twilio, SES), S3 put and delete commands.
- Stripe `create`, `update`, `del`, `cancel`; Clerk backend user and organization changes.
- `fetch` or `axios` with a method other than GET, HEAD or OPTIONS to an absolute address (not OAuth token, captcha or sign-in addresses).

`revalidatePath`, `revalidateTag` and cookie changes are not writes.

**Sign-in check.** A function counts because of what it does, not what it is called:

- `supabase.auth.getUser()`, `getSession()`, `getClaims()`; a sign-in that succeeded (`signInWithPassword`, `verifyOtp`, `exchangeCodeForSession`, `signInWithIdToken`);
- `auth()`, `getServerSession`, `currentUser()`, `auth.protect()` from their packages, `auth.api.getSession`, `getKindeServerSession`, `lucia.validateSession`;
- `jwtVerify`, `jwt.verify`, `getToken` from `next-auth/jwt`, `unsealData`, `getIronSession`; a webhook signature check (`constructEvent`, `verifyHeader`, `Webhook(...).verify`); `validateAuthorizationCode`. `jwt.verify` with a callback never throws, so only what the callback does after testing its error argument is guarded;
- `timingSafeEqual` when one side is a server secret or a signature (HMAC). Between two values that both come from the caller it proves nothing;
- a comparison of a value from the request with a server secret. A secret is one because of where it lives: a server-only environment variable (read directly, through a module constant, or through an env object built from `process.env`). Not secret: `NEXT_PUBLIC_` and other browser prefixes, and names that hold an address, id, mode or public key (`*_URL`, `*_ID`, `*_ENV`, `*ANON*`, `*PUBLISHABLE*`, `*PUBLIC*` and the like). A secret-named constant typed into the code is "could not verify".

**Not a sign-in check:** the `Origin`, `Referer` or `Host` header compared with anything; a header compared with a public value; a verification whose failure does not stop the action; the signed-in user's id compared with an id the caller sent (`user?.id !== body.userId` with nothing else is no check at all, since both sides can be undefined; `user.id !== body.userId` is "could not verify"); two values that both come from the caller.

- a project function that reaches one of the above, at most 3 files away. A project function that only loads a record, such as `getUser(id)`, is not a check;
- a function from a package (or from a file that does not exist) with one of the known names: `auth`, `getAuth`, `getUser`, `getSession`, `getClaims`, `getServerSession`, `currentUser`, `validateRequest`, `jwtVerify`, `getCurrentUser*`, `(require|assert|ensure)*(User|Auth|Session|Context|Admin|Member|Role|Permission|Owner|Access)*`. `getUser(id)` from a package is not a check;
- a name listed in `authHelpers` (see below).

**Ways of guarding that count.** Besides a signed-in user:

- an admin or role test at the top: `requireAdmin()` and the like, or a project function that tests the caller. An unreadable `isAdmin`, `isStaff`, `hasRole` or `hasPermission` is "could not verify";
- an API key or token: compared with a server secret, looked for in the server's own list (`env.API_KEYS.split(',').includes(key)`), or looked up in what the server stored (`findUnique` or `.eq()` by a header or cookie value);
- a signature: a webhook verification, or `verifyKey`, `verifySignature`, `verifyWebhookSignature`, `verifyRequestSignature` from a package;
- a shared secret header for jobs and internal calls, also through a helper that answers `Boolean(secret && header === ...)`;
- a wrapper or a middleware that does any of the above.

**A check has to be waited for.** An async function returns a "promise", a value that stands for an answer that has not arrived yet. Its check counts only when the action waits for it: `await`, `return`, or `.then`/`.catch` handling that stops the action. A call without `await` stops nothing, and `const session = auth(); if (!session)` tests the promise, which is never empty. VSG treats the common sign-in functions from packages as async. For another package function called without `await`, where VSG cannot tell, the result is "could not verify".

**A denial helper counts for what it does, not for its name.** `redirect()`, `notFound()`, `forbidden()` and `unauthorized()` stop the request when they are the framework's. A project function with one of these names is read like any other: one that only returns a value stops nothing. A change in a `finally` block runs even when the check inside `try` threw.

**`authHelpers`.** This setting in `vsg.config.json` lists the names of the project's own sign-in helpers. A name is accepted only when the handler's file defines it, imports it from the project, or imports it from a package. Built-ins and response helpers (`json`, `String`, `redirect` and the like) are never accepted. A project function that VSG can read and that looks up no caller is not counted and is reported (Ambiguous 8). When an action passes only because of this setting, the result is "could not verify" and names the helper: the setting never produces a clean pass on its own, and it never blocks.

**Tested.** The result has to be tested before the first write on every path: `if (!user) throw / return / redirect()`, a write placed inside `if (user) { ... }`, a ternary or `&&`, or a test of a value the check returned (`!session?.user`, `error`, `user.role !== 'admin'`, `result instanceof NextResponse`). A function that itself throws or redirects whenever there is no user (`requireUser()`, `auth.protect()`, the Next.js `verifySession` pattern) needs no test at the call.

## Vulnerable: rule `nextjs-action-write-no-auth`

One finding per action, located at the action. Subject `action:<file>#<name>`, key `<rule>:<subject>`. How serious it is: see "Block, or decide" below. A name that says it must work for somebody who is not signed in (asking for a password reset, sign-up, sign-in, a waiting list, a newsletter or contact form) lowers the finding to `medium` with confidence `medium`: it then says that this works for anyone, and its repair is to limit it, never to ask for a sign-in. The list is in `src/checks/_lib/signed-out.mjs` and goes by the whole name.

1. A server action that writes with no sign-in check before the write.
2. The sign-in lookup is called but its result is thrown away, or is used for something else than the write and never tested.
3. The write comes before the check.
4. The write happens in a followed function, and no check runs before it.
5. The only "check" is a project function that does not look up the caller.
6. A wrapper that VSG can read does not check the caller, and neither does the function it wraps.

## Block, or decide

Not seeing a sign-in check never blocks by itself: tracking addresses, embeds, checkouts and request forms are open on purpose. The finding is `high` (confidence `high`, blocks) only with one of these second signs, and names it (`src/checks/_lib/exposure.mjs`):

1. the path has a part `admin`, `superadmin`, `internal`, `staff`, `ops`, `backoffice`, `moderation`, `sudo` or `cron`, or the action's name has the word `admin`, `staff` or `moderator`;
2. it manages accounts (`auth.admin` delete, update or generate, Clerk user changes) or writes a role the caller chose;
3. it moves money (refund, payout, transfer, charge, subscription or payment change, a charge on a saved card);
4. it asks who is signed in, or checks a token or signature, and then changes data whatever the answer is;
5. it sets what somebody has paid for, holds or may do (a credit, balance or wallet; a field such as `paid`, `plan`, `credits`, `role`, `approved`), or cancels, archives or switches off records;
6. it overwrites a record with whatever fields the caller sends;
7. it sends invitations, or a message whose address and words the caller chooses;
8. it deletes records and no token or key is involved;
9. it changes a record chosen by an id from the request, with a client that skips row level security (a service-role or admin client), or in a table that other code in the project changes only after a check;
10. the other handlers beside it (the same first address part for routes, the same file for actions) check who is calling and are at least as many as the open ones.

Signs 4 to 10 are about changes: adding a row, and stamping a time or a counter, do not count for them (except where a message is sent).

Otherwise it is `medium` (confidence `medium`, never blocks): "works for anyone: check that is meant, and that it is limited". Its repair is to decide whether it must work signed out, then to limit it and make sure the id it acts on cannot be guessed or belongs to the caller. No repair asks for a sign-in unless one of the signs holds.

Where something that may be a guard is there and VSG cannot read whom it lets through (an unreadable wrapper or helper, a comparison it cannot judge, a token lookup, a middleware, a database function that reads the signed-in user itself, a helper named like a guard that is further away than VSG follows), there is no finding: the subject is "unverified" and the check's coverage entry says "guarded, not traced: ...", naming up to ten; the owner is not asked to check each one. That does not change the coverage status or the verdict.

**Repair text when it blocks.** Sign-in is never the only answer given: decide who may call it; signed-in users only means checking the caller and that the record is theirs; people without an account who act on one record of theirs need an unguessable token or a signed link; something anyone may send stays open; another system sends a secret; and in every case attempts are limited.

## Safe

1. A tested sign-in check comes before every write on every path.
2. A server action that performs no write.
3. A function in a `'use server'` module that is not exported, and a module without the directive.
4. A wrapper that VSG can read performs a tested check before it calls the wrapped function (including `.use()` middleware on an action client).
5. Public by purpose: sign up, sign in, sign out, password reset and magic link calls into the auth provider are not writes. After `signUp`, a write keyed to the new user's id is allowed.
6. Public by purpose: the action's only write is one insert into a table listed in `publicTables` or named like a form anyone may send (`waitlist`, `subscriber(s)`, `newsletter`, `contact(s)`, `lead(s)`, `feedback`). A table named `message(s)` is Ambiguous 10, not safe.

An insert into any other table from a signed-out caller blocks, except for the shapes below.

## Public by design: "could not verify", never a block

Some actions must work for someone who is not signed in. An action is reported as "could not verify" when every one of its changes fits one of these shapes:

1. Sign-up or sign-in: a password is hashed or a session is started, and the only changes add an account, session or token row (mail may be sent). A change that sets a role is not covered.
2. Password reset or magic link: a token row is added and mail is sent.
3. A row found by a secret token (unsubscribe, verify email).
4. Guest checkout: a Stripe checkout session with no customer id from the caller.
5. One row added to an inquiry, demo or quote request, early access, analytics or page view table, with mail only to an address written in the code.

## Ambiguous: rule `nextjs-action-auth-unverified`

1. A check or a test of the user appears but does not stop every path: inside a condition that does not contain the write, inside `try` with a `catch` that carries on, or a test with no `return` or `throw`.
2. Before the write the action calls something VSG cannot read whose name suggests a check, or hands the signed-in user to code VSG cannot read.
3. The session value is used in the write (`.eq('user_id', user?.id)`) without ever being tested.
4. The action is built by a wrapper from a package or a missing file, and its own body does not check.
5. A home-made session: a function reads a session cookie or `Authorization` header but VSG cannot see how it is verified. This applies when the value is handed to something VSG cannot read. A cookie or header that is only tested for being present, and never passed to anything that looks it up, is not a check at all: anyone can send a cookie with that name, so the action is vulnerable.
6. The only test is a record looked up by a token or code (an invite link).
7. The write cannot be followed or judged: chosen at run time, too many steps away, a function stored as a value, a mutating name from a file or project object VSG cannot read, an `rpc` whose name starts with `get_`, `list_`, `search_` or `count_`, an `rpc` whose SQL reads `auth.uid()` itself, or an address VSG cannot read.
8. A name in `authHelpers` resolves to a function that reaches no sign-in check. One item per helper, subject `authhelper:<name>`; the actions that call it are judged without it.
9. The writes are only a public form insert and a message to an address written in the code.
10. The only write is one insert into a table named `message(s)` that is not listed in `publicTables`.
11. No write was seen, but the action calls a project file VSG cannot find or read, or one more steps away than VSG follows.
12. A file VSG cannot follow to the end (a very long or deeply nested expression): one item for the file, the check is reported as degraded, and every other file is still judged.

## Subjects

Every action examined is listed in the result with state `safe`, `vulnerable` or `unverified`.

## Limits

VSG shows that a tested sign-in check exists, not that the record belongs to the caller. A write through a library VSG does not know is not seen. The public shapes go partly by table name, so a dangerous action written exactly like one of them would not block. Signs 9 and 10 see only what these checks follow. Role checks are not judged: any signed-in user passes, whether or not the action is meant for admins. Reads of private data, file system writes and deletes, and AI or other paid API calls are not writes. A write moved into an installed package VSG does not know is not seen. A table in `publicTables` is trusted even for rows that set a role. Server `getSession()` is accepted although Supabase advises `getUser()`. A server variable that is not really secret but is named like one is accepted in a comparison. A package function with a known sign-in name is trusted. A sign-up or password reset written in another shape than the ones above is reported like any other write. Route handlers and Pages API routes are the `route-auth` check.
