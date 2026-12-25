# env-exposure: private values behind a public environment name, and committed environment files

Frameworks compile any variable with a public prefix into the JavaScript sent to every visitor. A private value behind such a name is public.

Public prefixes: `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `VITE_`, `REACT_APP_`, `NUXT_PUBLIC_`, `GATSBY_`, `PUBLIC_` (SvelteKit, Astro), `VUE_APP_`, `NG_APP_`, `STORYBOOK_`, `REDWOOD_ENV_`, `RAZZLE_`, `SNOWPACK_PUBLIC_`.

Build settings that copy a value to the browser or app, whatever its name (all called a "passthrough" below):

- `next.config.{js,mjs,cjs,ts}`: `env` and `publicRuntimeConfig` (written in place, as `name.env = {...}`, or through an object constant of the same file) and `new DefinePlugin({...})` outside `if (isServer)`.
- `vite.config.*`: `define`, and the prefixes listed in `envPrefix` (which make matching names in the environment files next to it public).
- `nuxt.config.*`: `runtimeConfig.public`.
- `app.config.{js,ts,json}` and `app.json` (Expo): `extra`.

Category `secret` (a committed file without recognizable private values is `config`). Environment files are `.env`, `.env.*`, `.envrc`, `*.env` and `env.<mode>` such as `env.production`. Files considered: those, Dockerfiles (`ENV` and `ARG`) and text source (`js`, `ts`, `jsx`, `tsx`, `mjs`, `cjs`, `vue`, `svelte`, `astro`, `html`, `json`, `yml`, `yaml`, `toml`, `sh`), excluding lockfiles and minified bundles. Environment files at the project root and next to each `package.json` are read **whether or not git ignores them**. Values are read only to classify them: a finding shows the variable name, the file, the line and the kind of value recognized, never the value.

## When a name counts as used

1. It is assigned in an environment file.
2. Code reads it: `process.env.NAME`, `import.meta.env.NAME`, destructuring from either, or `$env/static/public` and `$env/dynamic/public`. A read that is only the presence test of an `if` which throws or exits (`if (process.env.NAME) throw ...`) is a guard, not a use. A comparison with another value, or `if (!process.env.NAME) throw`, is a use.
3. It is passed through a build setting listed above, or assigned by `ENV` or `ARG` in a Dockerfile.

A public name filled from another variable (`NEXT_PUBLIC_X=${NAME}`, `${{ secrets.NAME }}`) is judged by both names, with that variable's value when an environment file holds it.
4. A data or shell file (`json`, `yml`, `yaml`, `toml`, `sh`) assigns it, outside a comment line. In JavaScript and TypeScript, a string assigned to the name or to an object property of that name (not for the bare `PUBLIC_` prefix, which ordinary constants also use).
5. Any file writes a recognizably private value right after it.

A name that is only mentioned (a comment, a string in a list, a document) is not used and gives nothing.

## Name classes

Words are the name without its public prefix.

1. **Secret-only**: `SERVICE_ROLE`; `SECRET_KEY` or `SECRET_ACCESS_KEY`; `SECRET` as the final word; `PRIVATE_KEY`; `PASSWORD`, `PASSWD`, `PW` or `PWD` as the final word; `PASS` alone or after a login word (`SMTP_PASS`, `DB_PASS`, `ADMIN_PASS`, not `SEASON_PASS`); `STRIPE_SK`; `WEBHOOK_SECRET`; `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` (or `..._KEY`); a `KEY` or `TOKEN` directly after a provider with no publishable key (Groq, Mistral, Cohere, Replicate, DeepSeek, OpenRouter, Perplexity, ElevenLabs, Gemini, Hugging Face, Resend, SendGrid, Mailgun, Postmark, Twilio); and database addresses `DATABASE_URL`, `DB_URL`, `POSTGRES_URL`, `POSTGRES_PRISMA_URL`, `MONGODB_URI`, `REDIS_URL` (and the `URL`/`URI` forms of these), except Firebase's database URL. A name that starts like a switch (`HAS_`, `REQUIRE_`, `ENABLE_`, `SHOW_`, `IS_`, `USE_` and similar) is only suspicious, not secret-only.
2. **Plain**, even when a suspicious word appears earlier: a name ending in `URL`, `URI`, `PATH`, `ROUTE`, `ROUTES`, `LENGTH`, `MIN`, `MAX`, `ENABLED`, `BETA`, `MODE`, `NAME`, `LABEL`, `SYMBOL`, `TTL`, `TIMEOUT`, `COUNT`, or in a public identifier such as `CLIENT_ID`, `APP_ID`, `PROJECT_ID`, `MEASUREMENT_ID`, `PRICE_ID`; and any name with `MIN` or `MAX` as a word. The database addresses above are the exception, unless the name ends in `LABEL`, `NAME`, `CONFIGURED`, `HINT` or similar. `DIRECT_URL` is suspicious.
3. **Suspicious**: not secret-only and not plain, containing `SECRET`, `SERVICE_ROLE`, `PRIVATE`, `PASSWORD`, `TOKEN`, `KEY`, `AUTH` or `CREDENTIAL`.

## Value classes

1. **Private**: a JWT whose `role` claim is `service_role` (the public local demo key, issuer `supabase-demo`, excepted); `sb_secret_`; `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, `whsec_`; `sk-` (OpenAI, including `sk-proj-` and `...T3BlbkFJ...`) and `sk-ant-` (Anthropic); `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`; `AKIA` (AWS access key ID); `xox` (Slack); Resend, Groq, Hugging Face, SendGrid, Telegram bot, Supabase account (`sbp_`), Google OAuth client secret (`GOCSPX-`), xAI, Replicate and Perplexity key shapes; Discord and Slack webhook addresses; a private key block; an address with a user name and password (`postgres://user:pass@`, `mysql://`, `mongodb+srv://`, `redis://:pass@` and similar), unless the host is local, the password is a placeholder, or the host is a container name without a dot and the password is a throwaway one.
2. **Public**: a Supabase anon JWT (`role` `anon`, with an issuer and no `sub` claim) or publishable key, Stripe publishable key (`pk_`), PostHog project key (`phc_`), Sentry DSN, Google browser key (`AIza`), Mapbox public token (`pk.`).
3. **Harmless**: a boolean, a number of up to eight digits, an address without credentials or a secret in its query (chat webhook addresses are not harmless), a short relative path.
4. **None**: empty, a placeholder, or a reference such as `${OTHER}`.
5. **Unknown**: anything else.

Public-by-design names (used when no value decides): Supabase anon or publishable key, Stripe publishable key, PostHog, Sentry DSN, Google Maps browser key, Mapbox token, Firebase API key and database URL, Algolia search key, reCAPTCHA or Turnstile site key, `PUBLISHABLE`, `ANON_KEY`, `PUBLIC_KEY` (so also Clerk and VAPID public keys).

## Vulnerable: rule `public-env-secret`

Severity `critical` when the name contains `SERVICE_ROLE`, `SECRET` or `PRIVATE`, otherwise `high`. One finding per variable name for the whole project, located at its first appearance (files in sorted path order), with `subject` `env:<NAME>`. The evidence lists every other file and line where the name appears, up to ten. The text says whether VSG saw the name used in browser code (a `"use client"` file, `components/`, `hooks/`, `composables/`, `.vue`, `.svelte`), only in server files (`api/`, `server/`, `actions/`, `route.ts`, `middleware`, `"use server"`), or could not tell. The rating is the same: the name is the flaw.

1. A public-prefixed variable, whatever its name, with a private value in any environment file (ignored ones included) or written next to the name anywhere.
2. A public-prefixed variable with a secret-only name, when no readable value clears it. No value, an empty value or a placeholder does not clear it.
3. A passthrough entry that passes a server variable (or a literal) to the browser, judged by the same rules on both the left and right names and on any value of the right-hand variable. Located at the config line; the subject is the right-hand variable name. A test of a value (`!!x`, `x === 'on'`) passes nothing on.
4. A passthrough of the whole of `process.env` (subject `env:process.env`).

## Vulnerable: rule `committed-env-file` (category `secret`)

An environment file that is not an example file, is committed or sits in a served folder, and holds either a private value under any name, or a real-looking value under a name that holds a secret. Severity `critical`, confidence `high`, `subject` `file:<path>`. A served folder is `public/` or `static/` anywhere, or `dist/`, `build/`, `out/` at the root: there the file is reported even when git ignores it, and the finding says it is served.

A name holds a secret when it is secret-only, or (without a public prefix) ends in `TOKEN`, `API_KEY`, `ACCESS_KEY`, `KEY_BASE`, `ENCRYPTION_KEY`, `APP_KEY`, `SIGNING_KEY`, `SESSION_KEY`, `COOKIE_KEY`, `PAT`, `CREDENTIALS` or `SALT`, unless the name or value is public by design. A value looks real when it is at least 8 characters, is not a number, flag, address, reference, placeholder or stand-in (`test`, `dummy`, `fake`, `example`, `your`, `changeme` ...), and is not made only of everyday words and digits (`devpassword`).

Not blocking (category `config`), same rule: a committed environment file with only placeholder or public values (`high`), one that git neither tracks nor ignores (`medium`), and one VSG cannot check because git is not available (`high`, confidence `medium`, even with secrets inside, because it may never be committed).

## Vulnerable: rule `env-example-secret` (category `secret`)

An example file (`.env.example`, `.sample`, `.template`, `.dist`) that git has or would take and that holds a value with the shape of a real key. An example file is excused only for stand-ins. Severity `critical`.

Ambiguous, rule `env-example-secret-unverified`: an example file with a long, random-looking value of no known shape under a name that holds a secret.

## Git history: rule `committed-env-file-unverified`

In a git repository, the last 2,000 commits are read for environment files. When an earlier commit saved secrets (by the rules above) in a file that is now untracked, deleted or an untracked or cleaned example file, the subject `file:<path>` is `unverified` and the item says to rotate: removing the file does not remove the old copy. It never blocks.

## Retesting

No finding is "fixed" only because its subject is gone (`fixedWhenGone` is never set): a value may be public under another name, and a value that was committed or served stays leaked until it is replaced. The comparison then says that the value is no longer where it was and must still be revoked. A subject is `safe` only when every value behind it is positively harmless; anything else is `unverified`. The old subject `env:<PREFIX_NAME>` is listed as `safe` when a private variable `NAME` exists and nothing in the project could be carrying the value: every public variable is recognizably harmless, no committed or example file holds secrets, no component attribute is filled from a private variable, and every file was read. Otherwise a retest says it cannot verify.

## Safe

1. A recognizably public value behind a suspicious name, or a public-by-design name with no contrary value.
2. A harmless value behind a suspicious name (`NEXT_PUBLIC_ENABLE_PASSWORD_LOGIN=true`).
3. A secret-only name whose only values are booleans (or, for a database address, addresses without credentials).
4. A plain name with no private value: `NEXT_PUBLIC_APP_URL`, `NEXT_PUBLIC_PASSWORD_MIN_LENGTH`, `NEXT_PUBLIC_AUTH_URL`.
5. A privileged variable with no public prefix and no passthrough. Deciding whether it is used in browser code is a different check.
6. A guard that refuses a variable, and documents or lists that only mention one.

A `TOKEN` name that is public by design is listed once as information, rule `public-env-public-by-design`.

## Ambiguous: rule `public-env-unverified`

One item per variable name, located at its first appearance. It never blocks.

1. A suspicious name (not secret-only) with no readable value, only a placeholder, or an unknown value. Example: `NEXT_PUBLIC_API_TOKEN` read through `process.env` with no definition.
2. A suspicious name whose value is shaped like a credential that VSG cannot name (a session token, a `phx_` key).
3. A secret-only name whose values are all recognizably public (a service-role name holding an anon key): the value here is harmless, the name asks for a secret.
4. A spread into a passthrough that cannot be followed (`env: { ...shared }` with `shared` from another file).

## Subjects

Every finding carries `subject` (`env:<NAME>` or `file:<path>`) and `key` `<ruleId>:<subject>`. The result lists a subject for every public-named or passed-through variable and every environment file read, with `state` `vulnerable`, `safe` or `unverified`. A committed or unignored environment file with a non-blocking note is `unverified`.

## Limits

- Does not read values from the deployment host.
- Does not find a key typed directly into a client component or other code that no public variable name carries; that is the `secret-keys` check.
- A home-made password or token behind a public name with no secret word (`NEXT_PUBLIC_ADMIN_GATE`) has no shape to recognize and is not reported. After a rename to such a name a retest says it cannot verify the old finding.
- Does not follow a value through code that renames it, and in code and data files does not read a value written on another line.
- A server component that hands `process.env.NAME` to a client component is not reported (it only stops a retest from saying "fixed").
- In build settings, does not follow values made by functions or imported from other files, except as described for spreads. Does not read webpack files of their own, Angular `environment.ts`, or `NX_` variables (that prefix also names private Nx settings).
- Does not decide whether an unprefixed server variable reaches the browser by other means.
- Reads ignored environment files only at the project root and next to a `package.json`.
- Served folders are recognised by name only. An environment file deeper than one level in them and ignored by git is not read.
- Whether code runs in the browser is judged by the file's place and first lines only; imports are not followed.
- Test files and fixture folders are read like any other file: a private value behind a public name counts wherever it is written.
- A stand-in is recognised by being written words, repeated characters or counting runs; a made-up value that looks generated is treated as real.
- A committed password that is shorter than 8 characters or made of everyday words does not block.
- An AWS secret access key has no recognizable shape on its own; it is found by its name or by the access key ID next to it.
- Any `AIza` value is treated as a browser key, although other Google APIs use the same shape; a secret-only name still is not excused.
- History: environment files only, the last 2,000 commits; a shallow clone holds only part of it. VSG cannot check whether an old value was rotated.
- Files over 1 MiB and linked environment files are not read; the run is then marked `degraded`.
