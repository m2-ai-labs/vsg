# secret-keys: provider keys in source, build output and git history

A live key in a file is as good as public once the code is pushed, shared with an assistant or deployed. This check looks for keys of known providers by their fixed shapes, so that it stays quiet on ordinary strings.

Applies always. Never prints, stores or hashes a key. Evidence shows the provider, the file and line, and at most the fixed prefix (for example `sk_live_`) followed by the key's length.

## Detectors

| Provider | Shape | Rule suffix |
| --- | --- | --- |
| Supabase service role | A JWT (three base64url parts) whose decoded payload has `"role":"service_role"`. A JWT with `"role":"anon"` is public by design and never reported | `supabase-service-role` |
| Supabase secret | `sb_secret_` followed by 20 or more of `[A-Za-z0-9_-]` | `supabase-secret` |
| Stripe | `sk_live_` or `rk_live_` followed by 24 or more letters and digits. `whsec_` followed by 32 or more | `stripe` |
| OpenAI | `sk-proj-`, `sk-svcacct-` or `sk-admin-` followed by 40 or more of `[A-Za-z0-9_-]`, or `sk-` followed by 20 letters and digits, `T3BlbkFJ` and 20 more | `openai` |
| Anthropic | `sk-ant-` followed by 80 or more of `[A-Za-z0-9_-]` | `anthropic` |
| AWS | An access key id `AKIA` or `ASIA` plus 16 capitals and digits, with a 40-character secret within 5 lines of it | `aws` |
| GitHub | `ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` plus 36 letters and digits, or `github_pat_` plus 82 of `[A-Za-z0-9_]` | `github` |
| Private key | A `-----BEGIN ... PRIVATE KEY-----` or `... PRIVATE KEY BLOCK-----` block (RSA, EC, Ed25519, OpenSSH, PGP) with at least 48 characters of base64 body, on several lines, one line or split by spaces; a body of fewer than 5 pieces also needs its END line | `private-key` |

A key starts where the character before it is not part of a longer word (a written `\n` or `\t` counts as a break). The older OpenAI shape is exactly 20, the marker and 20; GitHub lengths are exact. The 40-character AWS secret must mix capitals, small letters and a digit, `/` or `+` (so a commit id does not count), and lie within 5 lines and 1,000 characters of the id (a minified file is one line).

Test keys are different: `sk_test_`, `rk_test_` and Stripe publishable keys (`pk_`) are never reported.

A match is a **placeholder** when its variable part is visibly written by a person: almost all of it is placeholder words (`your`, `key`, `here`, `sample`, `replace`, `fake`, `test` and the like), separators, repeated characters or counting runs; it starts with `fake` or `dummy`; it is one unit of up to 10 characters repeated; it holds `example`, `placeholder`, `samplekey`, `replaceme`, `changeme` or `redacted`; it holds one character eight times in a row; it is 20 or more letters of one case; or it is one digit run repeated. A single short word inside a random body does not make it a placeholder (about one real key in 180 holds one). The body of a private key is never judged by words. A file named `*.example`, `*.sample` or `*.template` is excused only for placeholders (there a value saying `NotReal` also counts): a key with a real shape in one is a finding. The public token of a local Supabase stack (issuer `supabase-demo`) counts as a placeholder. Placeholders are never reported. A made-up value that looks generated and only mentions such a word is reported.

## Where it looks

1. **Source** (rule prefix `secret-in-source-`): every project text file from `projectFiles(ctx)`, except lockfiles, `*.min.js`, `*.map`, images, fonts and other binary files (audio, video, archives, PDF, office documents, compiled files), the build output folders below, and files git ignores (a local `.env.local` is where a key belongs). Without git, the project's `.gitignore` files decide.
2. **Build output** (rule prefix `secret-in-build-`): files under `.next/static/`, `.next/server/` (only `*.js`, `*.html`), `dist/`, `build/`, `out/` and `public/` at the project root or next to any `package.json`, read directly with the same size limits, whether or not git ignores them. These folders are what gets served or shipped.
3. **Git history** (rule prefix `secret-in-history-`): in `deep` and `release` modes only. Added lines of every commit of every branch, limited to the scanned folder, read by `history.mjs` in the check's folder. It reads in parts of up to 500 commits (64 MiB of output and 120 seconds a part, halving a part that does not fit) for up to 6 minutes. A commit too large to search in full, and commits left when the time ran out, are named in the result, which then has reduced coverage; `--extended` runs a second history search (gitleaks). UTF-16 files are read in history too. A key that is also present in the current source is reported once, under source (unless source holds it only in a test path and history holds it elsewhere). Lockfiles, `*.min.js` and `*.map` are skipped as above; example files are read like any other.

## Vulnerable

Category `secret` for source and build output, `secret-history` for history. Confidence `high`.

1. Source: a non-placeholder key of any detector. Severity `critical` for Supabase service role, Stripe live, AWS and private keys; `high` for OpenAI, Anthropic and GitHub.
2. Build output: the same, severity `critical` for every detector, because the file is served to anyone.
3. History: the same severities as source. The fix text says the key must be revoked at the provider, because rewriting history does not un-leak it.

One finding per file and provider (key `<rule>:<file>`), located at the first match.

## Safe

1. Placeholders and test keys, as defined above.
2. A key read from the environment (`process.env.STRIPE_SECRET_KEY`) with no literal value.
3. A Supabase anon JWT, a Stripe publishable key.
4. A string that has a provider prefix but the wrong length or alphabet.

## Ambiguous: rule `secret-keys-unverified`

1. A non-placeholder match inside a test file, by the one rule all checks share (`isTestPath`): `__tests__/`, `__mocks__/`, `__fixtures__/`, `__snapshots__/`; `test/`, `tests/`, `e2e/`, `cypress/`, `playwright/`, `spec/`, `specs/` unless below `app/`, `pages/`, `routes/`, `api/`, `functions/` or `server/`; and `*.test.*` or `*.spec.*` outside `pages/`. It may be a real key pasted into a test.
2. An AWS access key id with no secret near it.
3. History could not be read in full in `deep` or `release` mode (git missing or failing, shallow clone, output too large): one project-level item saying history was not fully checked, and the result is `degraded`. A folder that is not a git repository has no history: that is said in the result's evidence and nothing is emitted. In `scan` mode history is simply not part of the check.

The test path rule applies to source and history. Build output is served to anyone, so a key there is vulnerable wherever the file sits; an AWS id with no secret is ambiguous there too. There is one item per file and provider.

## Subjects

- Source: `key:<file>#<provider>:<n>`, where `n` counts that provider's key-shaped values in the file, placeholders included (so a key replaced by a placeholder shows as safe). The finding key stays `<rule>:<file>`.
- Provider names in subjects: `supabase`, `stripe`, `openai`, `anthropic`, `aws`, `github`, `pem` (private keys; the shorter name keeps the report's redaction from reading the subject as a secret assignment).
- No key subject is ever `safe`, and `fixedWhenGone` is never set: a key that was committed, served or built stays leaked until it is revoked, so a retest says at best that it cannot verify and names the revocation. A placeholder gets no subject.
- Build output: `file:<path>`.
- History: `history:<provider>:<short commit id>:<file>`, the commit that first added a key. Never `fixedWhenGone`: history keeps the key, and the fix is revoking it.

## Limits

Seven providers. No generic high-entropy detection, so custom tokens and database passwords are not found. Does not check whether a key is still active. History covers the commits of reachable branches.

- A file over 1 MiB is searched in pieces. A file over 64 MiB, or one not reached once 256 MiB has been searched this way, or one that is not readable as text, makes the result `degraded` and is named.
- Build output means the folders listed above: `.output/`, `.svelte-kit/`, `.vercel/output/` and other tool folders are not read.
- `*.min.js` and `*.map` outside those folders are not searched, nor are lockfiles.
- Stripe test keys, Slack tokens and database passwords are not reported by this check.
- A key written with a base64, hex or other encoding, or with characters escaped, is not found. A key put together from pieces is found only as described under "Keys written in pieces" below.
- In a folder without git, the `.gitignore` reader is an approximation of git's rules; a `.gitignore` saved as UTF-16 ignores nothing, as in git.
- A folder with its own `.git` inside the project, and a folder link that leads outside it, are not read. Tool folders such as `.cache` are not read even when committed.
- History is read only in `deep` and `release` runs. Changes made only inside a merge commit, and commit messages, are not read.
- Test files (including `.env.test.local` and `openapi.spec.yaml`, which the shared rule counts as tests) give only "could not verify".

## Changed by the final review

This replaces anything above that says otherwise. A live-shaped provider key is reported and blocks in test files too, and a key joined from string literals with `+` is read as one key. Webhook signing secrets and private keys in test files stay "could not verify".

## Keys written in pieces

In a JavaScript or TypeScript file of the current tree, VSG puts together template literals, `[...].join()`, `.concat()` chains and `+` over string literals and `const` strings declared in that same file, and reports a known live key shape in the result like a whole key. It does not guess when a piece comes from another file, from the environment, from a function call or from a name that is declared more than once. It does not do this in history.
