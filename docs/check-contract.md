# Check contract

This is the frozen contract for a VSG check. A check is one folder, `src/checks/<id>/`, found automatically at startup.

## Module

`src/checks/<id>/index.mjs` exports:

| Export | Meaning |
| --- | --- |
| `id` | The folder name. |
| `title` | One line, plain language. |
| `modes` | Any of `scan`, `deep`, `url`, `release`. In-house code checks use `['scan', 'deep', 'release']`. |
| `requiredIn` | Leave as `[]`. The gate table in `src/core/gate.mjs` decides what is required. |
| `applies(ctx)` | `true`, or `{ applies: false, reason }` when the project has nothing for this check. |
| `run(ctx)` | Returns `{ status: 'ran', reason, findings, evidence }`. Set `degraded: true` when part of the input could not be read or parsed, and say which in `reason`. Only the field counts: a `reason` that starts with `degraded: ` is read as the field for checks from `VSG_EXTRA_CHECKS_DIR` alone. Optional: `code` (a short fixed name for the state) and `scope` (what was covered). Throwing marks the check as not run. A static check also has a time budget (60 seconds, or `timeBudgetSec`): one that uses it up counts as reduced coverage and says what it did not finish. |
| `extended` | `true` only for checks that need a downloaded tool or a token, or that run project code. Such a check is selected only with `--extended`. In-house checks do not set it. |

A check in the default profile must:

- Read files only through `projectFiles(ctx)` and `readText(ctx, file)` in `src/checks/_lib/source.mjs`. They enforce the size limits and never follow links.
- Never run, import or evaluate project code. Never use the network, with one exception: `deps-advisories` looks up package names and versions unless the run is offline (its README says exactly what leaves the computer). Never start a process, with one exception: a check may ask git read-only questions through the `git` helper in `src/checks/_lib/secrets.mjs`, which strips every setting that could make git run a command. Today that is the list of tracked files (`repoFiles(ctx)`, which works without git and then reports that it could not tell) and, in `env-exposure`, one bounded `git log` over environment files to see whether a removed secret is still in history.
- Parse JavaScript, TypeScript and JSX with `parseSource` in `src/checks/_lib/js-ast.mjs`. Do not add a dependency.
- Give the same result on every run over the same files. Sort anything that comes from a directory listing or a map.

`ctx` gives you `repo` (absolute path), `detection` (see `src/core/detect.mjs`: `nextjs`, `supabase`, `stripe`, `packageJsons` and more), `config` (the parsed `vsg.config.json`, including `authHelpers` and `publicTables`), `mode` and `log(line)`.

A folder in `VSG_EXTRA_CHECKS_DIR` can add checks, never replace one: using the id of a built-in check is refused. The result names the folder and the checks loaded from it.

## What a run leaves out

`projectFiles(ctx)` does not list everything on disk, and the result says what it left out (`Not looked at` in the terminal and `report.md`, `notLookedAt` in the JSON):

- Folders named like build output (`dist`, `build`, `out`, `coverage`, `venv`) are left out only with evidence: git ignores the folder, the project's own settings name it as the output folder, or it holds no hand-written source.
- Tool caches, other working copies git itself lists, separate repositories and submodules.
- Files no check needs (`src/core/generated.mjs`): generated, binary or pure data files. A large hand-written source or settings file is never one of these; it makes the run INCOMPLETE.
- A link to a folder inside the project is followed once. A link to code outside it is not followed and makes the run INCOMPLETE.

## Findings

Each raw finding is an object:

| Field | Rule |
| --- | --- |
| `category` | One of the categories in `src/core/findings.mjs`. The gate blocks by category: `secret` and `supabase` block at High or Critical, `code` blocks at High or Critical with confidence `high`. |
| `severity`, `confidence` | `critical`, `high`, `medium`, `low`, `info` and `confirmed`, `high`, `medium`, `low`. |
| `ruleId`, `tool: 'vsg'` | The rule id from the check's behavior spec. |
| `key` | Stable identity within the file, for example `<ruleId>:<function name>`. Never a line number and never a secret value. |
| `location` | `{ file, line }`, posix path relative to the project. |
| `title` | What is wrong, in one plain sentence a non-specialist understands. |
| `description` | What VSG saw. |
| `impact` | Why it matters: what an attacker can do, in one or two sentences. |
| `fix` | How to fix it, concrete enough to paste into a coding assistant. |
| `verify` | How to confirm the fix, ending with rerunning VSG. |
| `evidence` | The file, line and the few tokens that prove it. Never a secret value. |
| `cwe`, `refs` | Where they apply. |
| `unverified` | `true` for a "could not verify" item. See below. |
| `unlock` | Optional, for a "could not verify" item: the one step that would let VSG check it. Shown in the result. |

Write for a builder who is not a security specialist. No jargon without a plain explanation. No em-dashes.

## Three outcomes

Every check has exactly three outcomes for a piece of code, and its behavior spec in `docs/checks/<id>.md` says which is which:

1. **Vulnerable.** The check is sure. Emit a finding at High or Critical so the gate blocks.
2. **Safe.** Emit nothing from the rule.
3. **Ambiguous.** The check saw something relevant but cannot decide. Emit a finding with `unverified: true`, severity `medium`, confidence `low`, a rule id ending in `-unverified` and a title that starts with `Could not verify:`. Say what to look at by hand. It never blocks.

Guessing is a defect in both directions. A safe case that blocks and a vulnerable case that passes are both failures.

## Fixtures and tests

`test/fixtures/checks/<id>/` holds one small project per case and an `expected.json`:

```json
{
  "check": "<id>",
  "rules": ["<rule ids under test>"],
  "cases": {
    "vulnerable-1": { "kind": "vulnerable", "note": "what makes it vulnerable", "expect": [{ "ruleId": "...", "file": "path/in/case", "unverified": false }] },
    "safe-1": { "kind": "safe", "note": "...", "expect": [] },
    "ambiguous-1": { "kind": "ambiguous", "note": "...", "expect": [{ "ruleId": "...-unverified", "file": "...", "unverified": true }] }
  }
}
```

At least two cases of each kind. `file` is `null` for a project-level item. Write the fixtures and `expected.json` before the implementation and do not weaken them afterwards. Each case is a realistic small project: include the `package.json` that makes detection work, and keep it synthetic. Never copy code from a real product. Use obviously fake values for anything that looks like a key.

`node --test test/check-fixtures.test.mjs` runs every set. Add `test/<id>.test.mjs` for unit cases the fixtures do not cover.

`src/checks/<id>/README.md` documents: what the check finds, the syntax it supports, what it treats as ambiguous, and its limits (what it does not find).

## Subjects (what the retest comparison relies on)

A subject is the one thing a rule judges: a server action, a route handler, a table, a policy, a bucket, an environment variable name, a file. The retest comparison says "fixed" only when the same subject was looked at again and judged safe. "The finding is gone" is not enough, because renaming or moving code also makes a finding go away.

Every finding carries `subject`, a string of the form `<kind>:<name>`:

| Kind | Form |
| --- | --- |
| Server action | `action:<file>#<name>` |
| Route handler | `route:<file>#<METHOD>` |
| Table, view, function, bucket | `table:<schema>.<name>`, `view:<schema>.<name>`, `function:<schema>.<name>`, `bucket:<id>` |
| Policy | `policy:<schema>.<table>/<policy name>` |
| Environment variable name | `env:<NAME>` |
| A file whose presence is the problem | `file:<path>` |
| Anything else | a kind of the check's own, stable across runs, never containing a line number or a secret value |

The finding `key` is `<ruleId>:<subject>`, so two findings of one rule never share a key.

The check's result carries `subjects`, a list of every subject it examined in this run:

```js
subjects: [{ id: 'action:app/settings/actions.ts#updateProfile', file: 'app/settings/actions.ts', state: 'safe' }]
```

`state` is `vulnerable` (a blocking finding was emitted), `safe` or `unverified`. List safe subjects too: they are what proves a fix. A subject the check no longer sees is simply absent.

`safe` is a positive judgment, never the absence of one. A subject is `safe` only when the check followed every value and every guard it depends on to the end and found the thing that makes it safe: the sanitizer call around the final value, the comparison with a server-side value, the refusal that stops the handler before the action. Anything else is `unverified`, with a finding that says what could not be followed: a value that passes through a call, operator, container or file the check does not model; a guard recognised by its name, by a word in a comment or by text that is commented out; a file the check could not parse or did not read. A check that lists as `safe` whatever it did not flag makes the retest report "fixed" for a change that repaired nothing, which is the most damaging thing VSG can say.

Every check therefore has retest tests beside its fixture tests: for each kind of change that makes its finding go away without repairing it (rename, move, wrap in a helper, comment out, split across files, put behind a flag, change the shape of the value), a test that runs the check before and after and asserts the comparison does not say "fixed"; and for each fix the finding's own text recommends, a test that applies it and asserts "fixed".

Which files are tests, and so not judged as app code, is decided by one shared rule, `isTestPath` in `src/checks/_lib/test-files.mjs`. A check does not carry its own list of folder names. A check that leaves a file out for any other reason of name or place says so in its result.

Set `fixedWhenGone: true` on a finding only when removing the subject is itself the fix and nothing else could still carry the problem: a public variable whose value now exists only under a private name. Never set it on a finding about a secret value that reached a repository, a served file or a build: taking the value out of the files does not un-leak it, so the comparison says the value is no longer in the files and must still be revoked. Never set it on a finding about a package version either: a package that left the lockfile may have moved to a mirror or a fork. A variable that merely disappeared may have been renamed, and a secret that was committed stays in history after its file is removed, so those are reported as "cannot verify" with the advice to change (rotate) the secret. For everything else a subject that disappeared is also reported as "cannot verify".

## Changed by the final review

This replaces anything above that says otherwise. With `--compare`, a source-code finding that was must-fix earlier and now cannot be verified keeps the verdict from being PASS (INCOMPLETE) until it is fixed or accepted by a person in `vsg.accept.json`.
