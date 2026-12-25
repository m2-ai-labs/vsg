# Review contract (Deep level)

This is the frozen contract for the expert review. `vsg deep` runs the Quick checks, writes an inventory and a brief, and waits. The builder's coding assistant reviews the app and writes a review file. `vsg report` checks that file and gives the verdict. VSG never calls a model. Nothing in a review file can set a verdict, confirm a finding or mark coverage complete without the evidence described here.

Paths below are relative to the output folder (default `<project>/.vsg`).

## 1. Inventory: `inventory.json`

A deterministic list of the app's attack surface, built from source without running it. Same source, same file, byte for byte.

```json
{
  "schemaVersion": 1,
  "sourceHash": "<hash of the reviewed source>",
  "truncated": false,
  "items": [
    { "id": "route:GET /api/invoices/[id]", "kind": "route", "name": "GET /api/invoices/[id]", "file": "app/api/invoices/[id]/route.ts", "line": 6, "areas": ["access-control"], "review": true, "detail": {} }
  ]
}
```

Items are sorted by `id`. `review: true` means the review must account for the item.

| Kind | `id` | Source | `areas` | `review` |
| --- | --- | --- | --- | --- |
| `route` | `route:<METHOD> <url path>` | One per exported HTTP method of a Next.js App Router `route.*` file, SvelteKit `+server`, `+page.server` and `+layout.server` files, Astro endpoints and Remix loaders and actions. `pages/api/**` files and pages with `getServerSideProps`; Nuxt `server/api`, `server/routes` and `server/middleware` files; Supabase Edge Functions (`/functions/v1/<name>`); database functions the API can call (`POST /rest/v1/rpc/<name>`, `detail.rpc`); `middleware`, `proxy` and `hooks.server` files (`route:ANY (proxy)`, `detail.middleware`). | `access-control`, plus `webhooks-integrations` when the route reads a signature header or its path contains `webhook` or `hooks`, plus `payments` when the file imports `stripe` or a project file named for it (`@/lib/stripe`, `../billing`), plus `ai-features` when the file imports an AI SDK or a project file named for one | true |
| `action` | `action:<file>#<name>` | Each Next.js server action. Inline actions are named `<Enclosing>:inline`, with `:2`, `:3` for repeats. | `access-control`, plus `payments` or `ai-features` as for routes | true |
| `table` | `table:<schema>.<name>` | Each table, view and materialized view in an API-exposed schema after applying `supabase/migrations/*.sql` in order, `storage.objects` when it has policies, and tables that only a Prisma or Drizzle schema file or a `.from('name')` call names. `detail`: `{ "rls", "policies" }`, `{ "view": true, "materialized", "securityInvoker" }`, or for a table no Supabase SQL creates `{ "source": "prisma" \| "drizzle" \| "code" }` | `supabase` (`access-control` for a sourced table when Supabase is not detected) | true |
| `bucket` | `bucket:<id>` | Each storage bucket created in the migrations, declared in `config.toml` or created with `createBucket` (the last two carry `detail.source` `config` or `code`). `detail`: `{ "public": true \| false \| null }` | `supabase` | true |
| `area` | `area:<area>` | Area-level items for things no single file owns: `area:secrets-config` and `area:supply-chain` always. `area:mobile-expo` when Expo is detected. `area:desktop-python` when Python is detected. `area:input-handling` and `area:privacy-account-recovery` when there is any server entry point. `area:payments` when Stripe is detected. `area:ai-features` when an AI SDK is detected. | the named area | true |
| `area` | `area:entry-points`, `-trpc`, `-graphql`, `-workers`, `-convex`, `-firestore-rules`, `-jobs` | One per kind of handler VSG cannot list one by one. `detail.files` names the files to open (at most 200 listed, `detail.fileCount` counts all). `area:entry-points` with `detail.nothingFound` when a project declares a server framework and nothing was found. | `access-control`, plus what the files import | true |
| `env` | `env:<NAME>` | Each environment variable name referenced in source or environment example files. `detail`: `{ "public": true \| false }` | `secrets-config` | false |

Url paths: strip a leading `src/`, the `app/` or `pages/` folder, route groups such as `(dashboard)`, and the `route.*` file name. Keep dynamic segments as written (`[id]`). When the app folder is not at the project root, append ` @<folder>` to the id, for example `route:GET /api/x @apps/web`.

Test files (`*.test.*`, `*.spec.*`, `__tests__/`, `__mocks__/`, type declarations (`*.d.ts`), Python `test_*.py` and `*_test.py`, and anything in a `test/`, `tests/`, `e2e/` or `cypress/` folder that is not part of an `app/` or `pages/` address), `node_modules`, build output and VSG's own output are never inventoried. More than 2,000 reviewable items sets `truncated: true`, and a truncated inventory can never give a complete review.

## 2. Citation tokens

`vsg cite <file>:<start>[-<end>]` prints one token for those lines of a project file:

```
cite1:<start>-<end>:<hash>:<file>
```

- `<file>` is the project-relative path with forward slashes.
- `<hash>` is the first 20 hex characters of SHA-256 over `<file>`, a zero byte, and the cited lines joined with `\n` (line endings normalized to `\n`).
- A citation covers 1 to 200 lines.
- A token is valid when the file is a regular file inside the project (no path escape, no link out of it), the lines exist, and the hash matches the file as it is when `vsg report` runs.

`vsg cite --json` prints `{ "token", "file", "start", "end", "lines": ["..."] }`.

## 3. Review file: `agent/findings.json` (schema version 2)

(The `findings.json` directly in the output folder is VSG's own results file, not this one.)

```json
{
  "schemaVersion": 2,
  "agent": { "name": "claude-code", "version": "2.1.0", "model": "the-model-id" },
  "dispositions": [
    { "item": "route:GET /api/invoices/[id]", "status": "finding", "findings": ["F1"] },
    { "item": "action:app/(dashboard)/settings/actions.ts#updateCompanyProfile", "status": "protected", "citations": ["cite1:7-9:0123456789abcdef0123:app/(dashboard)/settings/actions.ts"], "note": "getUser() is called first and the update is limited to the signed-in user's own profile row." },
    { "item": "area:payments", "status": "not_applicable", "reason": "Stripe is only used for hosted Checkout links created in the dashboard. No amount is computed in this code." }
  ],
  "findings": [
    {
      "id": "F1",
      "item": "route:GET /api/invoices/[id]",
      "area": "access-control",
      "weakness": "missing-ownership-check",
      "severity": "high",
      "confidence": "high",
      "title": "Any signed-in customer can read any invoice by its id",
      "scenario": "...",
      "impact": "...",
      "fix": "...",
      "verify": "...",
      "citations": ["cite1:12-19:89abcdef0123456789ab:app/api/invoices/[id]/route.ts"],
      "reproduction": { "type": "none" }
    }
  ]
}
```

### Dispositions

Every inventory item with `review: true` needs exactly one disposition.

| `status` | Required | Meaning |
| --- | --- | --- |
| `protected` | 1 to 50 valid citations of the guard, and a `note` of 20 to 1,000 characters. What the citation must show depends on the item (below) | The item was reviewed and the cited code protects it |
| `finding` | `findings`: one or more ids. Each is either a finding in this file that names the same `item` and was accepted (at least one of them citing the item's own code), or the `VSG-...` id of an open finding from VSG's own checks in this run that is about this item | The item has a problem |
| `has_findings` | `findings`: one or more ids, each an accepted finding in this file (naming any item) or the `VSG-...` id of an open finding from VSG's own checks. Only for `area` items. An area item with `detail.files` needs its citations as for `finding` on entry points (below) | The area has problems, and they are filed on these items. Reported as "has findings", never counted as protected |
| `not_applicable` | `reason` of 20 to 1,000 characters. Only for `area` items. An area item with `detail.files` also needs a citation from one of them | The area does not apply to this app, and why |
| `not_checkable` | `reason` of 20 to 1,000 characters and a citation of a line that uses the table. Only for a table with `detail.source` `code` | The rules that protect it are not in the project |

A route, action, table or bucket that exists is never "not applicable". A route that is public on purpose is `protected`, with a note that says why that is safe.

**`protected` must point at code.** At least one cited line must be neither blank nor only a comment, and the rule below on the item's own code must be met by those code lines. A table known only from the code is never `protected` (below). VSG does not judge whether the cited code protects anything.

**The item's own code.** For a route or action, a citation must overlap the handler's own lines: the handler that starts on the item's line, or something in the same file that the handler uses. An import line, or another handler, does not count. A file that is a handler as a whole (an Edge Function, middleware, a Nuxt server file) is its exports and top-level calls. A database function is the SQL statements that name it. When VSG cannot read the file well enough to find the handler, any line of the item's file counts. For a table, view, materialized view, bucket or `storage.objects`, a citation must overlap a statement in a SQL file under `supabase/` that names it. For an area item with `detail.files`, a citation from one of those files; for another area, any citation from the reviewed source.

**Tables and buckets no Supabase SQL creates** (`detail.source`). A table known only from a `.from('name')` call can never be `protected`: its rules are only in a dashboard. It is answered `not_checkable` or with a finding. One known from a Prisma or Drizzle schema, or a bucket from `config.toml` or `createBucket`, may be `protected` by citing the place it is known from. Whatever the answer, the report lists every one of them under "Could not be checked from the code", so a pass never hides it. A finding about such an item may cite any code that names it.

**Entry-point items.** For `area:entry-points` and `area:entry-points-...`, every named file must be cited in the disposition or in an accepted finding (or hold the VSG finding the disposition names). At most the first 40 files are required; when there are more, the report says how many were not.

**A VSG finding is about an item** when it judges the same thing (the route's method and file, the action, the table or one of its policies, the bucket or a storage policy), or, when it names no such thing, when it sits in the item's own file (not for a table or bucket with `detail.source`: only a finding that names it). For an area it is a finding of a check that belongs to that area, one in a file the item names, or one in a file that holds an item of that area.

While any open finding of VSG's own is about an item, whatever its rating, `protected` and `not_applicable` are rejected for it; `not_checkable` is rejected while a must-fix (blocking) one is. Use `finding` (for an area item, `has_findings`) with that `VSG-...` id.

### Findings and observations

A finding is something a person could do, and to whom: read, change, delete or spend something that is not theirs, get in without permission, or knock the service over. A hardening note with no such path is an observation. Anything that fits the definition of a finding must be a finding.

`observations` is an optional top-level list, at most 200 entries: `{ "item": "<inventory id>", "title": "<at most 200 characters>", "note": "<one or two sentences, at most 600 characters>", "citation": "<optional token>" }`. They never change the verdict, a count or an item's status, so an item with only observations may be `protected`. An entry that names no inventory item is left out, and an invalid citation is left off; the report says so. The report lists the first 15 under "Suggestions from your assistant, not findings" and counts the rest, the terminal gives the count, and `--json` carries them as `observations`.

An item that an accepted finding names counts as accounted for even when its disposition line is missing, but only when the finding cites the item's own code and the `dispositions` list is not empty.

Rejected: an unknown item id, a second disposition for the same item, a disposition that does not meet the rules above, and a `protected` or `not_applicable` disposition for an item that also has an accepted finding, or for an area item when an accepted finding cites one of the area's own files (use `has_findings`).

### Findings

- `id`: unique in the file, `F` followed by digits.
- `item`: an inventory id (any kind except `env`).
- `area`: one of `access-control`, `supabase`, `payments`, `webhooks-integrations`, `input-handling`, `secrets-config`, `ai-features`, `privacy-account-recovery`, `mobile-expo`, `desktop-python`, `supply-chain`.
- `weakness`: one of the classes below.
- `severity`: `critical`, `high`, `medium`, `low`, `info`. `confidence`: `high`, `medium`, `low`. The assistant can never write `confirmed`.
- `title` (at most 200 characters), `scenario`, `impact`, `fix`, `verify`: non-empty text.
- `citations`: 1 to 10 valid tokens. A finding with any invalid token is rejected as a whole. A token is valid for the review only when its file is part of the reviewed source (section 5, "Same source") and is not a test file: a file made after `vsg deep`, a dependency or a test cannot be evidence.
- `reproduction`: `{ "type": "none" }` or `{ "type": "test", "command": "...", "testFile": "..." }`.
- `relatedTo` (optional): the id of an open finding of VSG's own checks. For a problem in the same code with a different or worse effect, or a different fix; never the same statement again (VSG cannot judge that). Any other id rejects the finding. The report shows it directly under that VSG finding, except that a must-fix or a High or Critical one is not moved under a finding that does not block; each then names the other.
- `alsoAffects` (optional): 1 to 20 `{ "item": "<inventory id>", "citation": "<token>" }`, other items the same flaw passes through and the one fix covers. Each must be a reviewable item other than `item`, and its citation must show that item's own code; otherwise the whole finding is rejected. Such an item is accounted for by the finding: its disposition may be `finding` listing it, and it cannot be `protected` while listed.

One finding per fix, filed on the item where the missing check belongs.

A finding's identity is `area`, `item` and `weakness`. Rewording the title does not make a new finding. A second finding with the same identity in one file is rejected.

Weakness classes: `missing-authentication`, `missing-ownership-check`, `missing-role-check`, `cross-tenant-access`, `mass-assignment`, `client-trusted-value`, `missing-signature-verification`, `replay-or-duplicate-processing`, `injection`, `unsafe-output`, `secret-exposure`, `excessive-data-exposure`, `insecure-database-policy`, `insecure-storage-policy`, `unsafe-file-handling`, `server-side-request-forgery`, `open-redirect`, `prompt-injection`, `unsafe-model-output-use`, `weak-account-recovery`, `missing-rate-limit`, `insecure-configuration`, `business-logic-abuse`, `access-not-revoked`, `data-not-deleted`, `payment-state-not-verified`, `other`.

## 4. Reproductions and proof tokens

A reproduction is a test the assistant writes in the project's test folder. VSG runs its command without a shell, from the project root, with two extra environment variables:

- `VSG_PROOF_TOKEN`: a random one-time token made for this single command run.
- `VSG_PROOF_HELPER`: the absolute path of VSG's helper module.

The test must end by reporting one of two outcomes through the helper:

```js
const { reproduced, notReproduced } = await import(pathToFileURL(process.env.VSG_PROOF_HELPER).href);
// callAs(user) stands for your own few lines that call the real handler with fake request and session objects
// The control: the owner can read their own record. If this fails, the test set-up is broken and the test reports nothing.
if ((await callAs('user-a')).status !== 200) throw new Error('control failed: the owner cannot read the record');
const response = await callAs('user-b'); // user B asks for user A's record
if (response.status === 200) reproduced('user B read a record of user A');
else if (response.status === 403 || response.status === 404) notReproduced('user B was refused');
// Anything else (a server error, say) reports neither outcome.
```

The helper prints one line, `VSG-PROOF <token> reproduced` or `VSG-PROOF <token> not-reproduced`, after a line break of its own, so unfinished output before it does not hide it. Tests in other languages print the same line themselves.

Run by hand, without `VSG_PROOF_TOKEN`, the helper does a dry run: it prints "Dry run", what the test would report, and no proof line. `VSG_PROOF_HELPER` is set only during `vsg report`. A test reads the helper from that variable and from nowhere else, so no path of one machine is written into the project; it stops with a one-line message when the variable is unset. For a dry run by hand the brief prints the PowerShell and POSIX commands that set the variable for that one run.

A command that is itself a shell or runs another command line is not run: `cmd`, `powershell`, `pwsh`, `sh`, `bash` and other shells, `env`, `xargs`, `wsl`, `sudo` and the like, and shell script files (`.cmd`, `.bat`, `.ps1`, `.sh`, `.vbs`, `.wsf`). Code typed on the command line is not run either (`node -e` or `-p`, `python -c`, `ruby -e`, `perl -e`, `php -r`, `deno eval`, `npm` or `npx -c`), so that the test is a file you can read. The result is "reproduction did not run", with the reason.

| What the command printed | Result | Effect |
| --- | --- | --- |
| one or more lines `VSG-PROOF <this run's token> reproduced` and no `not-reproduced` line for this token | reproduced | The finding is confirmed: a command the assistant wrote printed the proof line |
| one or more lines `VSG-PROOF <this run's token> not-reproduced` and no `reproduced` line for this token | not reproduced | The flaw may be fixed, or the test may be wrong. The finding keeps its severity, is not confirmed, and is listed under "Reported, test did not show it" |
| anything else: no proof line for this token, both outcomes, only lines with another token, a crash before reporting, a syntax or import error, a timeout | reproduction did not run | Cannot confirm the finding. The finding keeps its unreproduced standing and the reason is shown |

A proof line is a whole line. One leading `# ` is allowed, because `node --test` prints a test's output that way when it is piped. The exit code is never used to decide the outcome.

## 5. What `vsg report` checks, in order

1. **Same source.** The review belongs to this project and this source. If source files changed after `vsg deep`, the review must be redone. Test files (the same rule as the inventory, section 1; SQL under `supabase/` always counts as source), dependencies, build output and VSG's own output are not part of the reviewed source, so the assistant can add reproduction tests without making the review stale. A `spec/` or `fixtures/` folder of its own is source. Every file that holds an inventory item is also hashed on its own.

   `vsg deep` also records a fingerprint of what its own checks found. If `findings.json` in the output folder no longer holds that (edited, emptied, or written by an older VSG), the result is incomplete: run `vsg deep` again.
2. **Policy lock.** `vsg.accept.json` and `vsg.config.json` are hashed when the brief is written. If either changed, the result is incomplete and the changed file is named. The owner reruns `vsg deep` to accept the change.
3. **File shape.** Schema version 2, no `verdict` field, all fields as above.
4. **Citations.** Every token is checked against the source.
5. **Findings.** Accepted or rejected one by one, with the reason.
6. **Dispositions.** A disposition that names a rejected finding is told why that finding was rejected. Accepted or rejected one by one against an inventory that `vsg report` builds again from the source (the inventory file in the output folder is for the assistant to read and is not trusted). Every reviewable inventory item must end up accounted for.
7. **Reproductions.** Run for accepted findings, most severe first, at most 20, each with its own proof token.

## 6. Coverage and verdict

- Rejected findings and dispositions are not findings and are not counted. `report.md` lists each one under "Parts of the review file VSG did not accept". The terminal says first that the review file was not accepted and how many problems there are (a missing disposition counts as one), says each cause once with a count and at most three examples, and does not repeat the list under "Did not run" or "Next". `findings.json` and `--json` carry the same as `reviewProblems`.
- One coverage entry per review area that has at least one reviewable item: `review:<area>`. It is complete only when every item in the area has an accepted disposition. Otherwise it is not run, with the unaccounted items listed, and the verdict is `INCOMPLETE`. A `not_checkable` table counts as answered: the area is complete and the report lists the table as not checked.
- The report has a section "Reported, test did not show it" for every finding whose test did not show it, most severe first, and lists under "Judged by your assistant" every `protected`, `has_findings`, `not_applicable` and `not_checkable` answer.
- A review file with an empty `dispositions` list never completes an area that has items, even when it has findings.
- The expert review is part of a Deep check. `requiredChecks.remove` cannot take `agent-review` out of a Deep or release run: VSG says it ignored the setting, and without a review the result is incomplete. For the Quick level, use `vsg scan`.
- A reproduced `critical` or `high` finding blocks. A `critical` finding with valid citations that is not reproduced (no test, a test that did not run, or a test that did not show the flaw) blocks as "needs confirmation". Other review findings are reported and do not block.
- A high or critical review finding that no test VSG ran has confirmed, that does not block and that the owner has not accepted, makes the verdict `INCOMPLETE` (a blocking finding still gives `BLOCKED`). Medium and low ones do not change the verdict.
- The first line of every Deep result says how many `protected`, `has_findings`, `not_applicable` and `not_checkable` answers rest on the assistant's judgment. The report starts with the same line, and `--json` has it as `restsOnAssistant`.
- A high or critical review finding that is not confirmed and does not block is listed apart from the other findings, in the report and in the command output, so a pass never hides it. `vsg report` also prints the findings whose test did not show them in their own list, with the High and Critical ones called out.
- A review finding's "Where" is its first citation; its identity follows the inventory item. The assistant's own id is shown beside VSG's (`VSG-1a2b3c4d (your assistant's F2)`).
- The terminal, `report.md` and the evidence of a review finding say how far it was proved in the same three phrases: "Confirmed by a test VSG ran", "Reported with a cited location, no test" (with "its test did not run" when there was one) and "Reported, test did not show it". `report.md` adds that VSG checked that the cited lines exist. Review findings carry `evidenceType: "assistant-review"`, their citations, weakness class, inventory item and reproduction state.

## Retest (`vsg deep --compare`)

A finding from the review is called fixed only when all of these hold: the earlier run confirmed it with a test; VSG runs that same command again against the current code and it reports "not reproduced"; the new review accounts for the item the finding was about; and the new review reports nothing else from the assistant on that item. The assistant's new answer alone never makes it fixed.

The test is kept by content. When a finding is confirmed, VSG stores a fingerprint of the test file, of the other files the command names, and of the test files those import by relative path. If one is changed or gone, or the command does not name the test file, the finding is "cannot verify". So is a finding that had no confirmed test, or whose test now reports nothing. When the test still shows the flaw, the finding is still present and confirmed, whatever the new review says. A rating cannot be lowered between runs: the earlier rating stands for the gate unless the owner accepts the finding. An earlier must-fix or unproven serious finding that is "cannot verify" keeps the run `INCOMPLETE` until the owner records it. This does not cover a test that imports files by a computed path, or changes to a test runner's own configuration.

Text read from the earlier run is cleaned of control characters and line breaks before it is printed or written.

## Running the review from a command

`vsg deep --agent-command "<command>"` runs a command that does the review, or set `{ "agentReview": { "command": "..." } }` in `~/.vsg/settings.json` (`$VSG_HOME/settings.json`). The command line wins. VSG prints the command before it runs it. A command named in the project's `vsg.config.json` is never run: a file in the project must not decide what runs on your computer. VSG says when it ignored one. A settings file inside the project is ignored the same way.

## 7. Hard stops

These must never happen. Each has a test.

1. A finding accepted with an invalid citation.
2. A pass with an unaccounted inventory item.
3. A finding marked confirmed without this run's proof token.

## 8. What this does not defend against

The review is written by the builder's own assistant on the builder's own machine. VSG checks what can be checked mechanically: that cited code exists and is unchanged, that every item is accounted for, that a confirmed finding was reported by a command the assistant wrote, and that policy files did not change. It cannot check that a note is true, that a test is honest, or that nobody deliberately rewrote files in VSG's output folder. An assistant that sets out to deceive can. The checks are there to stop the common failures: stopping early, citing from memory, and counting a broken test as proof.
