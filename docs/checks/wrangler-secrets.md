# wrangler-secrets: secrets in Cloudflare Workers configuration

Values under `vars` in `wrangler.toml` / `wrangler.json` / `wrangler.jsonc` are plain text, are committed with the code and are shown in the Cloudflare dashboard. Secrets belong in `wrangler secret put` or a local `.dev.vars` file that is not committed.

Category `secret`. Applies when the project has a `wrangler.toml`, `wrangler.json` or `wrangler.jsonc` file (at the root or next to any `package.json`).

A value is **private** by the same value rules as `env-exposure.md` (recognizable provider keys, service-role tokens, private key blocks, URLs with embedded credentials). A name is **secret-like** by the same name rules (it contains `SECRET`, `SERVICE_ROLE`, `PRIVATE`, `PASSWORD`, `TOKEN`, `KEY`, `AUTH` or `CREDENTIAL`, and not `PUBLIC`, `PUBLISHABLE`, `ANON_KEY`, `SITE_KEY` or `CLIENT_ID`).

The value rules are `classifyValue` in `src/checks/_lib/key-shapes.mjs`, which shares one shape table with `secret-keys`: it also knows Stripe test keys, Slack tokens and webhook addresses. A key inside a longer value counts (after `Bearer `, inside a JSON string). A URL counts when it holds a password (before the `@`, or as `?password=`) and its host is not this machine; a password may start with `%` or `$`. An AWS access key id with no secret key beside it is ambiguous, as is a Google `AIza` key under a Gemini name. Placeholders and the local Supabase demo token never count.

A value is **opaque** when it is at least 12 characters with no spaces, looks generated, and is not a URL, a domain name, a plain word or words, a number, a public key or a placeholder. A URL (anything starting with `scheme://`) is never treated as opaque: one with a password on another machine is private, any other is not reported.

An opaque value matters only under a secret-like name. In `vars`, an opaque value under a name that does not look like a secret is treated as safe: nothing is reported. In a committed `.dev.vars` the name need not look like a secret, because the whole file is meant to stay on your machine: any opaque value counts, unless its name looks public.

## Vulnerable

Rule `wrangler-secret-in-vars`, severity `critical`, confidence `high`:

1. A `vars` entry (top level or under any `[env.<name>.vars]`) whose value is private.

Rule `wrangler-dev-vars-committed`, severity `critical`, confidence `high`:

2. A `.dev.vars` or `.dev.vars.<env>` file (`.dev.vars.example` included, where only recognisable keys count) that is tracked by git (or, outside a git repository, not matched by `.gitignore`) and holds at least one private value. Inside git, a file that is not yet tracked is not reported by this rule.

## Safe

1. `vars` entries with public values: URLs without credentials, booleans, numbers, environment names, publishable keys.
2. Bindings (`kv_namespaces`, `d1_databases`, `r2_buckets`, `services`, `queues`): ids, not secrets.
3. A `.dev.vars` file that is ignored by git and was never committed, or `.dev.vars.example` with placeholders.

## Ambiguous: rule `wrangler-vars-unverified`

1. A `vars` entry with a secret-like name and a value VSG cannot classify (a long opaque string that matches no provider shape).
2. A tracked `.dev.vars` (or, outside git, one `.gitignore` does not cover) with no private value and at least one opaque value under any name that does not look public.

## Limits

Reads TOML and JSON with comments. Does not read values set in the Cloudflare dashboard. Never prints or stores a value. Subjects: `var:<file>#<env or top>/<NAME>` and `file:<path>`. `fixedWhenGone` is never set. A subject is `safe` only when its values are positively harmless (placeholder, number, switch, plain words, address with no login, public key) and git history holds no key for it (for a `.dev.vars` file: it was never committed); otherwise it is `unverified`. A name or path with unusual characters is described, never pasted into a command.

- Only `vars` is read: not `[define]`, Hyperdrive connection strings or other sections.
- Only `wrangler.toml`, `wrangler.json` and `wrangler.jsonc` at the root or beside a `package.json`: not `wrangler.<name>.toml`, nor a Pages project with no configuration file.
- Under a secret name, a password that is short or made of words, or a value of fewer than 12 characters, is not reported. Database passwords are recognised only inside a URL.
- A value that is encoded or split over several variables is at most "could not verify".
- A default password such as `postgres` is taken for a stand-in even on a public database host; `user:password` in one value is at most "could not verify".
- Not reported: a secret made only of letters or of words, a `.dev.vars` holding only a Gemini key or a short password, a `.dev.vars` that is not committed yet, and a configuration file in a folder with no `package.json`.
