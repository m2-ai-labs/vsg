# Secrets and configuration

OWASP Top 10:2025: A02 Security Misconfiguration, A04 Cryptographic Failures, A07 Authentication Failures. vsg's secret scanners find key-shaped strings in files, history and build output. You judge the things they cannot: which variables are exposed to the client, how sessions and tokens are handled, and whether security settings match the product's needs.

## Where to look

- The brief's environment variable names, `.env.example`, `next.config.*`, `app.config.*`, `vercel.json`, `supabase/config.toml`, Dockerfiles and CI workflows.
- Prefixes that publish a variable to the browser or app bundle: `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `VITE_`, `REACT_APP_`. Anything with this prefix is public.
- Session and cookie code: `cookies().set`, `Set-Cookie`, JWT creation and verification, `next-auth`/`@supabase/ssr` setup.
- Security headers and CORS: `next.config.js` `headers()`, middleware, `Access-Control-Allow-Origin`.
- Crypto use: `crypto`, `bcrypt`, `jsonwebtoken`, `Math.random()` used for tokens, hard-coded keys or IVs.
- Logging calls that print request objects, headers or tokens.

## What to check

1. **Secrets with a public prefix.** A service-role key, Stripe secret key, AI API key or database URL in a `NEXT_PUBLIC_` or `EXPO_PUBLIC_` variable ships to every visitor. Name the variable, cite where it is read, and never copy its value.
2. **Server secrets used in client code.** A client component or Expo screen that imports a module reading `process.env.SECRET_THING`. In Next.js, a file without `'use client'` is server-only, but a shared module imported by a client component is not.
3. **Hard-coded credentials and default passwords** in source (not tests), including admin bootstrap accounts and "temporary" tokens. Cite the place; never repeat the value.
4. **Sessions and cookies.** Session cookies should be `HttpOnly`, `Secure`, `SameSite=Lax` or `Strict`, with a sensible lifetime. Tokens in `localStorage` are readable by any script that runs on the page (an XSS multiplier); weigh it against the product's XSS exposure.
5. **JWT handling.** Signature verified (not just decoded), algorithm pinned, `exp` enforced, secret strong and not shared across environments, no `alg: none`. A decoded-only token used for authorization is a High finding.
6. **Randomness and crypto.** `Math.random()` for tokens, reset codes or ids; MD5 or SHA-1 for passwords; passwords hashed without a slow hash (bcrypt, scrypt, argon2); static IVs; comparing secrets with `===` where timing matters (`crypto.timingSafeEqual`).
7. **CORS.** `Access-Control-Allow-Origin: *` together with credentials, or reflecting the request `Origin` with credentials allowed, on authenticated routes.
8. **Security headers.** Missing `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, clickjacking protection (`frame-ancestors`). Usually Medium or Low; report once for the product, not per route.
9. **Debug and verbose modes** left on in production config: `NODE_ENV` checks that expose stack traces, source maps containing secrets, `debug=true` flags, GraphQL introspection or admin panels reachable in production.
10. **Environment separation.** Same keys in staging and production, production data in preview deployments, or preview URLs with auth disabled.
11. **Logging.** Tokens, passwords, full request bodies or personal data written to logs or analytics events.

## What safe looks like

```ts
import 'server-only'
export const adminClient = () => createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)
```

The URL is public on purpose. The key has no public prefix and the module cannot be imported into client code.

## What a finding looks like

```ts
createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!)      // key is in the browser bundle
const claims = jwt.decode(token); if (claims.role === 'admin') { ... }    // decoded, never verified
const resetCode = Math.random().toString(36).slice(2, 8)
```

VSG's own checks report many public-prefix and committed environment file cases. Point `area:secrets-config` at the `VSG-...` id and add only what they missed.

**Weakness classes:** `secret-exposure`, `insecure-configuration`, `weak-account-recovery` (predictable reset codes), `missing-authentication` (unverified tokens).

## Prove it

Where there is code to run, run it: a tampered or expired token is accepted, or the issued cookie lacks `HttpOnly` or `Secure`. Generate test secrets at run time. A variable name or a config value is shown by its citation; use `{ "type": "none" }` for those.

## Severity guidance

- **Critical**: a live service-role, database or payment secret key reachable by clients or committed to the working tree.
- **High**: JWTs decoded without verification, session cookies readable by script on a product with known XSS surface, authenticated CORS reflection, password hashing with a fast hash.
- **Medium**: secrets shared between environments, so that a test or preview setup can reach real data.
- **Observation, not a finding**: missing security headers such as Content-Security-Policy, cookie settings left at their defaults, published source maps, verbose logs without sensitive values.

## Common false positives

- Public-by-design keys: the Supabase anon key, Stripe publishable key, Firebase web config, analytics write keys, Mapbox public tokens.
- Placeholder values in `.env.example`, documentation and test fixtures.
- `Math.random()` for UI effects, shuffling or non-security ids.
- `SameSite=None` where cross-site embedding is a deliberate feature.
- Missing headers already set by the hosting platform. Confirm in `vercel.json`, `next.config.js` or the live response headers vsg's live checks recorded.
