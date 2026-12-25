# env-exposure

Finds private keys and passwords that reach the browser or app through public environment variable names (`NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `VITE_` and others) or build settings, secrets in committed environment and example files, and secrets that git history still holds. The exact rules are in `docs/checks/env-exposure.md`.

## What it reports

| Rule | Meaning |
| --- | --- |
| `public-env-secret` | A public variable or build setting holds a private value, or its name only ever holds a secret. Blocks. |
| `public-env-unverified` | Could not verify: a suspicious name with no value, a value VSG cannot classify, or a spread it cannot follow. Never blocks. |
| `public-env-public-by-design` | Information only: a `TOKEN` name that is a key meant to be public. |
| `committed-env-file` | A `.env` file that is committed, not ignored, or cannot be checked without git. Blocks (`secret`, critical) when it is committed and holds a private value, or a real-looking value under a secret name. |
| `env-example-secret` | An example file holds a real-shaped key. Blocks. `-unverified` when it only looks random. |
| `committed-env-file-unverified` | Git history still holds secrets of an environment file that was removed, untracked or cleaned. Says to rotate. Never blocks. |

Every finding has a `subject` (`env:<NAME>` or `file:<path>`), and the result lists a state for each subject examined. Values are classified as they are read and are never kept, logged or written into a finding.

## Files

| File | Holds |
| --- | --- |
| `values.mjs` | Pure name and value classifiers, and the decision that combines them. |
| `uses.mjs` | Pure parsers: where a variable is defined, read or passed on (code, environment files, Dockerfiles, build settings). |
| `history.mjs` | One read-only `git log` over environment files. |
| `findings.mjs` | The wording of each finding. |
| `env.mjs` | Reads the files and puts it together. |

## Retest

"Fixed" for a public variable needs a positive sign (the subject judged safe), never just a missing name. See "Retesting" in the spec.

## Limits

See "Limits" in the behavior spec. The ones most likely to matter: home-made secrets under neutral public names are not recognized; a server component passing a private value to a client component is not reported; short or word-like committed passwords do not block; history covers environment files only.
