# cors-credentials: any website allowed to call the API with the user's cookies

`Access-Control-Allow-Credentials: true` together with an origin that reflects whatever the caller sends (or a wildcard pattern) lets any website a signed-in user visits read their data from your API.

Category `code`. Applies always (JavaScript and TypeScript projects; configuration files of Vercel, Netlify and Cloudflare).

## Vulnerable: rule `cors-any-origin-with-credentials`

Severity `high`, confidence `high`. One finding per configuration site.

1. `Access-Control-Allow-Origin` set from the request's `Origin` header with no allow-list check (`res.setHeader('Access-Control-Allow-Origin', req.headers.origin)`, `headers.set(..., request.headers.get('origin'))`), together with `Access-Control-Allow-Credentials: true` in the same handler, middleware or header rule.
2. The `cors` package (Express), `@fastify/cors`, `hono/cors`, `@elysiajs/cors`, socket.io, NestJS `enableCors` or the Next.js config configured with `origin: true` plus `credentials: true`, an `origin` function that always calls back with `true`, or a regular expression that is not anchored at both ends or that has an unescaped `.` before the domain (`/example.com$/` matches `evil-example.com`; `/^https:\/\/.*example\.com$/` matches `https://evilexample.com`). `@elysiajs/cors` with no `origin` setting counts too, because its default accepts every website. An end-anchored pattern that starts at an escaped dot and names a whole domain (`/\.example\.com$/`) is safe, except on a shared hosting domain (`.vercel.app` and similar).
3. A check with `origin.endsWith('example.com')`, `origin.includes('example.com')` or `startsWith('https://example.com')` (which accepts `https://example.com.evil.net`) guarding a reflected origin with credentials.
4. `Access-Control-Allow-Origin: null` with credentials.

## Broken setup: rule `cors-wildcard-with-credentials`

Severity `medium`, confidence `high`. Reported, does not block.

A literal `*` together with credentials, in hand-written headers, a configuration file or a library setting (`origin: '*'` with `credentials: true`; also `credentials: true` with no `origin` in a library whose default is `*`). Browsers refuse the pair, so the request fails. The finding says so, and says that echoing the caller's origin is the dangerous "fix". A `*` that is only a fallback after `||` or in one branch of a ternary is ignored.

## Safe

1. `Access-Control-Allow-Origin: *` without credentials (the browser refuses to send cookies).
2. A reflected origin checked against an exact allow-list (`allowed.includes(origin)`, a `Set` lookup, `===` comparisons) or a fully anchored pattern with escaped dots. A list written in the code whose entries are environment variables (`[process.env.APP_URL, ...]`) is an exact list.
3. A fixed single origin.
4. Reflection with credentials on a development-only branch (`process.env.NODE_ENV !== 'production'` / `=== 'development'`).
5. A `cors()` setup (any of the libraries above) made only inside a development-only branch, for example `if (process.env.NODE_ENV === 'development') app.use(cors({ origin: true, credentials: true }))`.

## Ambiguous: rule `cors-unverified`

1. An `origin` function or allow-list built from an environment variable that VSG cannot read, with credentials on. This includes a list split or parsed from an environment variable.
2. Reflection and credentials set in different files (middleware and route) where VSG cannot tell whether they apply to the same response.
3. A hand-written `Access-Control-Allow-Origin: *` without credentials, on a handler that itself (or through names it uses) reads the `Authorization` header: not exploitable through cookies, but any site can call the API with a stolen or user-pasted token. This is for information. It is reported as `cors-unverified` (severity `medium`, confidence `low`) and does not block. A `*` set through a library or a configuration file gives it when the project reads an Authorization header.

## Limits

Does not see CORS configured at a proxy, API gateway or storage bucket (Supabase and S3 bucket CORS are separate). Subject: `cors:<file>#<enclosing function, METHOD or rule source>`.

## Changed during build

- "Applies always" is implemented as: applies when a JavaScript, TypeScript or hosting configuration file has a cross-origin setting (or cannot be read). A project with none is "did not apply", so a general check does not hide the "no checks for your framework" warning.
- An end-anchored pattern that starts at an escaped dot and names a whole domain (`/\.example\.com$/`) is safe, like `endsWith('.example.com')`: only subdomains end that way. The same on a shared hosting domain (`.vercel.app` and similar) is vulnerable.
- A literal `*` with credentials does not block, because browsers refuse the pair (see "Broken setup"). `null` with credentials, an echoed origin, `origin: true` and loose matches still block.
- A list written in the code whose entries are environment variables (`[process.env.APP_URL, ...]`) is an exact list. A list split or parsed from an environment variable is "could not verify".
- Ambiguous item 3 is judged per setting: the handler that sends `*` must itself (or through names it uses) read the Authorization header.
- A helper that sends back an origin it is given, or reads it from the request, is judged where it is called: safe when every call it can find checks the origin first. No call found for a helper given an origin is "could not verify".
- An allow-list that contains `"null"` is vulnerable. A pattern with an open part under a shared hosting domain is vulnerable, and "could not verify" when the owner's own suffix follows the open part.
- A development switch written as `true` or `false` in the code is judged by that value, not by its name.
- Two `app.use` calls (or a route and an `app.use`) on the same app that send the echo and the credentials are one setting, reported under the first of the two.
- Ambiguous item 3 now also covers a `*` set through a library or a configuration file, in a project that reads an Authorization header. It is for information and never blocks: a wildcard cannot use cookies.
- Files that count as tests are not checked. The result names those that set CORS.
