# wrangler-secrets

Finds secrets in Cloudflare Workers configuration: private values under `vars` (top level and `[env.<name>.vars]`) and a `.dev.vars` file that git carries. Behavior: `docs/checks/wrangler-secrets.md`.

## What it finds

- `wrangler-secret-in-vars`: a private value under `vars` (top level or `[env.<name>.vars]`).
- `wrangler-dev-vars-committed`: a `.dev.vars` file that git carries and that holds a private value.

## Syntax read

- `wrangler.toml`: tables, dotted tables and keys, basic, literal and multiline strings, inline tables, arrays. A line it cannot read is skipped and the result says `degraded`.
- `wrangler.json` and `wrangler.jsonc`: JSON with comments and trailing commas.
- `.dev.vars`, `.dev.vars.<env>`: `NAME=value` lines.

## Ambiguous (rule `wrangler-vars-unverified`)

A secret-like name with a long value of no known provider, a committed `.dev.vars` with only such values, an AWS key ID with no secret beside it, or a Google key under a Gemini name.

## Limits

- Values set in the Cloudflare dashboard are not read.
- Configuration files must be at the root or next to a `package.json`.
- Inside git, an untracked `.dev.vars` that nothing ignores is not reported here.
- Only `vars` is read, not `[define]`, Hyperdrive or other sections, and not `wrangler.<name>.toml` or a Pages project with no configuration file.
- Short or word-like passwords under a secret name are not reported; database passwords are recognised only inside a URL.
- A default password such as `postgres` is taken for a stand-in even on a public database host. `user:password` in a single value is at most "could not verify". A `.dev.vars` holding only a Gemini key or a short password is not reported.
- A retest says "fixed" only for a harmless value with no key in git history, or a `.dev.vars` that was never committed.
- Never prints or stores a value.
