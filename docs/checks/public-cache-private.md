# public-cache-private: private responses marked cacheable by everyone

A response with `Cache-Control: public` (or `s-maxage`) can be stored by the CDN and served to the next visitor. On a page or API route that returns one user's data, that hands their data to someone else.

Category `code`. Applies when the project is Next.js, or has a `vercel.json`, `netlify.toml`, `_headers` file or `wrangler` config.

A **private path** is a route that reads the session (calls a sign-in check as defined in `server-action-auth.md`, reads the `cookie` or `authorization` header, or reads a cookie that identifies the caller, see "Changed during build"), or whose URL contains a segment such as `account`, `admin`, `billing`, `dashboard`, `me`, `profile`, `settings`, `user`, `users`, `orders`, `invoices`, `inbox`, `messages`.

## Vulnerable: rule `public-cache-on-private-response`

Severity `high`. Item 1 has confidence `high` and blocks. So does item 2 when VSG can tie the rule's pattern to a signed-in page or route under it: one that checks the session (its own code, or a layout below the app folder), or a Next.js middleware matcher that requires a session. When VSG cannot tie it, item 2 is High with confidence `medium`, does not block, and the finding says so. A retest of a rule that blocked and can no longer be tied reads "cannot verify", not fixed. These are also High with confidence `medium`: item 3 (`revalidate` or `force-static`) and the Workers cache case in item 4. Every `public-cache-unverified` finding is `medium` / `low` and does not block.

1. A route handler or `getServerSideProps` that reads the session and sets `Cache-Control` containing `public` or `s-maxage` (with a value above 0) on its response, without `private` or `no-store`.
2. A header rule in `next.config.*` `headers()`, `vercel.json`, `netlify.toml` or `_headers` that sets `Cache-Control` with `public` or `s-maxage` on a source pattern that covers a private path (a catch-all such as `/(.*)`, `/api/(.*)` counts when the project has at least one route that reads the session and no narrower rule overrides it).
3. A route handler that reads the session and exports `revalidate` with a positive number or `dynamic = 'force-static'`.
4. A Worker that stores a signed-in request's answer with `caches.default.put` (or an opened cache) under a URL-only key, or marks it public for a shared cache. Subject `route:<file>#FETCH`.

## Safe

1. `private`, `no-store` or `no-cache` on private responses.
2. `public` caching on static assets (`/_next/static/`, `/static/`, `/assets/`, image, font and script extensions) and on routes that do not read the session.
3. `stale-while-revalidate` together with `private`.

## Ambiguous: rule `public-cache-unverified`

1. A header rule with `public` whose source pattern VSG cannot match against the route list (a regular expression with lookarounds, a `has` condition).
2. A route that sets `public` caching, does not visibly read the session, and calls a project helper VSG cannot read. That means: a function imported from a project path VSG cannot find; a function from a package whose name contains `auth`, `session` or `viewer` (not `next-auth` or `@auth/`, whose sign-in calls are known); a helper chain more than 3 calls deep; a wrapper around the handler that VSG cannot judge; or a handler that is itself re-exported from a package or an unreadable file. A helper VSG can open and follow is read, and is not in this list.

## Limits

Does not see caching configured at the CDN dashboard or in middleware that rewrites headers at runtime. Subjects: `route:<file>#<METHOD>` and `header-rule:<file>#<source pattern>`.

## Changed during build

- A value with `public` whose every lifetime is zero (`public, max-age=0, must-revalidate`, Vercel's own default) does not count. `CDN-Cache-Control` and the other CDN headers count with `max-age` above 0.
- Item 1 reads "reads the session" as: a sign-in check, the `cookie` or `authorization` header, or a cookie. A single cookie counts only when it identifies the caller: it is passed to a sign-in or session call, or its name contains `session`, `sess`, `sid`, `token`, `auth` or `jwt`, or starts with `sb-`, `next-auth`, `__Secure-next-auth`, `authjs`, `__session` or `__clerk`. Any other cookie with public caching is "could not verify", naming the cookie (`sidebar` names are preferences although they contain `sid`). A whole cookie jar or `Cookie` header that is passed on still counts. Cookies that only go to a database client (no sign-in call) are also "could not verify", whatever the URL.
- Public caching used only on the signed-out branch, or on an error response (status 400 or higher), is safe. Public and private values in one handler that VSG cannot tie to a branch, and `Vary: Authorization` or `Cookie`, are "could not verify".
- Workers were added: `caches.default.put` (or an opened cache) of a signed-in request's answer under a URL-only key is rule `public-cache-on-private-response` with confidence `medium` (does not block). A key VSG cannot judge is "could not verify". Subject `route:<file>#FETCH`.
- The override rule follows each format: in `next.config` a later rule wins; elsewhere a narrower rule wins.
- Header names held in constants are followed. A CDN header that is public counts even when `Cache-Control` is private.
- A signed-in answer with `max-age` above 0 and no `private`, `public` or `s-maxage` is "could not verify": a shared cache that follows RFC 9111 may keep it.
- A value used only when `NODE_ENV` is not production is left out; production is what is judged.
- A header `x-user-id` (or `x-...-user`, `x-...-uid`) set by middleware, and Stack Auth's `getUser()`, count as reading who is calling.
- Header rules built by code VSG does not work out, in a file that sets caching, are "could not verify". A route covered by a vulnerable or unread rule is not listed as safe.
- Remix, React Router, SvelteKit, Astro and Nuxt handlers are not read. When their server files set caching the run has reduced coverage and says so.
