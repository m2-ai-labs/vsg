# secret-keys

Finds keys of seven providers by their fixed shapes: Supabase service role and secret keys, Stripe live and webhook secrets, OpenAI, Anthropic, AWS, GitHub and private key blocks. Behavior: `docs/checks/secret-keys.md`. Shapes: `src/checks/_lib/key-shapes.mjs`.

It looks in source files, in build output (`.next/static`, `.next/server`, `dist`, `build`, `out`, `public`, at the root and next to any `package.json`) and, in deep and release runs, in the git history.

A key is held in memory only, to tell whether history and source hold the same one. No output holds a key, a piece of it or a hash of it: only the fixed prefix and the length.

## Ambiguous (rule `secret-keys-unverified`)

A real-shaped key in a test file (the shared `isTestPath` rule); an AWS access key ID with no secret near it; history that could not be read in full.

## Limits

- No search for custom tokens or passwords, and no check whether a key is still active.
- A file over 1 MiB is searched for keys in pieces. A file over 64 MiB, any large file once 256 MiB has been searched this way, or one that is not readable as text is not searched; the result then says `degraded` and names it. Files up to 1 MiB are read within 64 MiB per run.
- Files the operating system writes and files that are not text are passed over and listed under "Not looked at".
- Files git ignores are not reported (outside build output). Without git the `.gitignore` files decide, so an ignored `.env.local` is skipped in a folder that is not a repository too (a local file is where a key belongs; `env-exposure` still reads it for public names).
- Example files (`*.example`, `*.sample`, `*.template`) are read; only placeholder values in them are excused.
- History: every commit, read in parts, for up to 6 minutes; what is left or too large for one part is named in the result. Changes made only inside a merge commit are not seen. An AWS secret added in a different commit from its ID is not paired with it.
- A key split over several strings, encoded, escaped or encrypted is not found.
- Text that runs on for more than 512 characters after a key prefix is not treated as a key.
- `.output/`, `.svelte-kit/`, `.vercel/output/` and other tool folders are not read; `*.min.js` and `*.map` outside the build folders are not searched.
- A folder with its own `.git` inside the project, and code reached through a folder link that leads outside it, are not read: scan those folders themselves. Tool folders such as `.cache` are not read even when committed. History is read only in deep and release runs, and commit messages are not read.
- A retest never says "fixed" about a key: it may have been moved, hidden or copied, and it stays leaked until it is revoked at the provider.
