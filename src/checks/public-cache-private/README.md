# public-cache-private

Finds answers that belong to one signed-in person but are marked so a shared cache (a CDN) may give them to the next visitor. The full rules are in `docs/checks/public-cache-private.md`.

## What it finds

- A Next.js route handler, Pages API handler or `getServerSideProps` that reads who is calling and sends `public` or `s-maxage` (blocks).
- A header rule in `next.config`, `vercel.json`, `netlify.toml` or `_headers` that makes private pages public (does not block).
- A signed-in handler with `revalidate` or `force-static`, and a Cloudflare Worker that caches signed-in answers (do not block).

## Supported syntax

Header objects, `set`, `setHeader`, `append`, `header`, `headers['Cache-Control'] = ...`, header names and values held in constants, helper functions up to 3 calls deep, ternaries and `if` branches. The CDN headers (`CDN-Cache-Control`, `Vercel-CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, `Netlify-CDN-Cache-Control`, `Surrogate-Control`) count even when `Cache-Control` says private.

## Ambiguous ("could not verify", never blocks)

A pattern or `has` condition VSG cannot match, a helper it cannot read, cookies that only reach a database client, a cookie that does not look like a login, mixed public and private answers, `Vary` on the login, a header value worked out while running, `max-age` on a signed-in answer without `private`, and header rules built by `map` or other code.

## Not covered yet

- Caching set in the CDN dashboard, or headers rewritten by middleware while running.
- Express, Hono and edge function handlers. In Workers only the cache API and the `fetch` handler are read.
- Remix, React Router, SvelteKit, Astro and Nuxt handlers are not read. When their server files set caching, the result says "could not verify" (reduced coverage).
- Narrowing a header rule changes which rule VSG looks at, so a comparison with an earlier run asks you to confirm that repair by hand.
- `unstable_cache` and other data caches.
- `force-static` or `revalidate` pages (only route handlers are judged).
- Private pages with no sign-in read and no word such as `account` or `admin` in the URL.
- A login cookie with an unusual name is reported as "could not verify", not as a finding.
