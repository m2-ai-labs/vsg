# cors-credentials

Finds cross-origin (CORS) settings that let any website call the API with the visitor's cookies. The full rules are in `docs/checks/cors-credentials.md`.

## What it finds

The caller's origin echoed back without an exact check, `null` with credentials (also as an entry of an allow-list), loose string tests and patterns (also anything under a shared hosting domain such as `.vercel.app`), a development switch that is written as true in the code, and library settings that accept every site. A literal `*` with credentials is reported at Medium without blocking, because browsers refuse it.

## Supported syntax

Hand-written headers in route handlers, Pages API, middleware, edge functions, Workers and Express handlers; `cors`, `@fastify/cors`, `hono/cors`, `@elysiajs/cors`, `@koa/cors`, NestJS `enableCors` and `NestFactory.create`, socket.io; header rules in `next.config`, `vercel.json`, `netlify.toml`, `_headers`. Guards are followed through `if`, early returns, ternaries, `switch`, object maps, lodash `includes`, names and project helpers. A helper that echoes an origin is judged at the places that call it. Project patterns are read, never run.

## Ambiguous ("could not verify", never blocks)

A list from an environment variable or from code VSG cannot read; echo and credentials split across middleware and a route; a helper that VSG cannot find any call of; a pattern with an open part followed by your own suffix on a shared hosting domain; `*` on a handler that reads the Authorization header (for a library or header rule: in a project that reads it anywhere). The `*` note is for information: a wildcard cannot use your visitors' cookies.

## Not covered yet

- Settings at a proxy, API gateway or storage bucket (Supabase and S3 bucket CORS are separate).
- Header names worked out while running, and header objects filled in a loop.
- Apollo Server and GraphQL Yoga CORS options, and helpers reached only as a method of a class.
- A branch for a made-up environment name (for example `APP_ENV !== 'production'`) is taken to be development only.
- Files that count as tests (for example under `test/` or `e2e/`) are not checked. The result names those that set CORS.
