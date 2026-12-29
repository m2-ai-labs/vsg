# Review contract (Deep level)

This is the frozen contract for the expert review. `vsg deep` runs the Quick checks, writes an inventory and a brief, and waits. The builder's coding assistant reviews the app and writes a review file. `vsg report` checks that file and gives the verdict. `vsg review` does all of that in one command: it starts the builder's own assistant for each part and writes the same review file from the answers (section 9). VSG never calls a model. Nothing in a review file can set a verdict, confirm a finding or mark coverage complete without the evidence described here.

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

## 3. Review file: `agent/findings.json` (schema version 3)

A version 2 file (2.0.0-alpha.1) is still accepted, without the parts that version 3 added. Any other version is refused with one message that names the version needed.

(The `findings.json` directly in the output folder is VSG's own results file, not this one.)

```json
{
  "schemaVersion": 3,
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
      "rating": { "who": "any_account", "gets": "others_data", "much": "some", "often": "unlimited" },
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
| `disputed` | `reason` of 20 to 1,000 characters and citations of code lines | One part of the review reported a problem here and another says the code prevents it. The item is answered. It is never counted as protected and does not hold the verdict |
| `not_checkable` | `reason` of 20 to 1,000 characters and a citation of a line that uses the table. Only for a table with `detail.source` `code` | The rules that protect it are not in the project |

A route, action, table or bucket that exists is never "not applicable". A route that is public on purpose is `protected`, with a note that says why that is safe.

**`protected` must point at code.** At least one cited line must be neither blank nor only a comment, and the rule below on the item's own code must be met by those code lines. A table known only from the code is never `protected` (below). VSG does not judge whether the cited code protects anything.

`vsg review` writes one more status, `read` (version 3): the item was read and no finding names it. It has a `reason` and no citations, and VSG accepts it only for an item that its own record of the assistant's log (`agent/reading.json`, tied to this run) shows as read. In a review done by hand it is refused.

**The item's own code.** For a route or action, a citation must overlap the handler's own lines: the handler that starts on the item's line, or something in the same file that the handler uses. An import line, or another handler, does not count. A file that is a handler as a whole (an Edge Function, middleware, a Nuxt server file) is its exports and top-level calls. A database function is the SQL statements that name it. When VSG cannot read the file well enough to find the handler, any line of the item's file counts. For a table, view, materialized view, bucket or `storage.objects`, a citation must overlap a statement in a SQL file under `supabase/` that names it. For an area item with `detail.files`, a citation from one of those files; for another area, any citation from the reviewed source.

**Tables and buckets no Supabase SQL creates** (`detail.source`). A table known only from a `.from('name')` call can never be `protected`: its rules are only in a dashboard. It is answered `not_checkable` or with a finding. One known from a Prisma or Drizzle schema, or a bucket from `config.toml` or `createBucket`, may be `protected` by citing the place it is known from. Whatever the answer, the report lists every one of them under "Could not be checked from the code", so a pass never hides it. A finding about such an item may cite any code that names it.

**Entry-point items.** For `area:entry-points` and `area:entry-points-...`, every named file must be cited in the disposition or in an accepted finding (or hold the VSG finding the disposition names). At most the first 40 files are required; when there are more, the report says how many were not.

**A VSG finding is about an item** when it judges the same thing (the route's method and file, the action, the table or one of its policies, the bucket or a storage policy), or, when it names no such thing, when it sits in the item's own file (not for a table or bucket with `detail.source`: only a finding that names it). For an area it is a finding of a check that belongs to that area, one in a file the item names, or one in a file that holds an item of that area.

While any open finding of VSG's own is about an item, whatever its rating, `protected` and `not_applicable` are rejected for it; `not_checkable` is rejected while a must-fix (blocking) one is. Use `finding` (for an area item, `has_findings`) with that `VSG-...` id.

### Findings and observations

If somebody can do or get something they should not, it is a finding, whatever its size. An observation is advice with no such claim: nobody gains and nobody is harmed as the code stands.

`observations` is an optional top-level list, at most 200 entries: `{ "item": "<inventory id>", "title": "<at most 200 characters>", "note": "<one or two sentences, at most 600 characters>", "citation": "<optional token>", "minor": <optional true> }`. They never change the verdict, a count or an item's status, so an item with only observations may be `protected`. An entry that names no inventory item is left out, and an invalid citation is left off; the report says so. The report lists the first 8 that are not `minor` under "Suggestions from your assistant, not findings" and counts the rest, the terminal gives the count, and `--json` carries them as `observations`.

An item that an accepted finding names counts as accounted for even when its disposition line is missing, but only when the finding cites the item's own code and the `dispositions` list is not empty.

Rejected: an unknown item id, a second disposition for the same item, a disposition that does not meet the rules above, and a `protected` or `not_applicable` disposition for an item that also has an accepted finding, or for an area item when an accepted finding cites one of the area's own files (use `has_findings`).

### Parts added in version 3

All are optional. A review done by hand may leave them out.

| Key | What it holds |
| --- | --- |
| `notChecked` | What the reviewers say they could not judge, at most 5,000 short texts. Shown, never judged |
| `takenBack` | Problems a reviewer reported and took back after looking again, with the reason, at most 5,000 short texts. Shown, never judged |
| `rules` | The rules of the business the review went by, at most 5,000 (below) |
| `challenges` | Outcomes of the second look, at most 10,000 (section 9) |
| `packages` | Whether the app reaches a known hole in a package, at most 100 (section 9) |
| `unfinished` | Parts of the review that did not finish: `{ "pass", "title", "reason" }`. Any entry makes the coverage entry `review:passes` not run, so the verdict is `INCOMPLETE` |
| `method` | How the review was done: the parts, tries and times, with the assistant, version and model that answered each part. Shown, never judged |
| `carried` | Counts of the answers kept from an earlier review (section 10) |

A finding may also carry `"carried": "kept"` or `"carried": "needs_review"` (section 10).

### Rules and who said them

`rules`: `{ "id": "R1", "topic", "kind", "statement", "provenance", "question", "citations" }`.

- `provenance`: `documented` (citations needed), `inferred` or `unknown`. A file that says `owner_recorded` is refused: only the owner's answers in `vsg.rules.json` can be that, and VSG reads them from there itself.
- `kind`: `common` (almost every business holds it) or `choice` (a decision of this business).
- `topic`: `paid`, `free`, `see`, `change`, `refund`, `admin` or `other`.

`vsg.rules.json` in the project holds `{ "rules": [{ "id": "O1", "topic", "kind", "asked", "question", "answer", "rule", "answeredOn" }] }`. `answer` is `yes`, `no` (not a rule here, the app is meant to allow it) or `changed` (`rule` holds the owner's words). An owner's answer applies to a rule of the review with the same wording. The file is not part of the reviewed source. It is under the policy lock (section 5), and `vsg rules` is how the owner confirms a change.

### Findings

- `rule` (optional): the id of the rule the finding rests on, `R...` from this file or `O...` from the owner's. VSG copies the rule and its provenance into its own finding (`review.rule`). An unknown id is dropped and the finding stays. A finding without a rule is treated as resting on none.
- `id`: unique in the file, `F` followed by digits.
- `item`: an inventory id (any kind except `env`).
- `area`: one of `access-control`, `supabase`, `payments`, `webhooks-integrations`, `input-handling`, `secrets-config`, `ai-features`, `privacy-account-recovery`, `mobile-expo`, `desktop-python`, `supply-chain`, `cost-abuse`.
- `weakness`: one of the classes below.
- `rating` (version 3, optional): `{ "who", "gets", "much", "often" }`. When present, VSG works `severity` out from it and ignores the written one. Without it the written `severity` counts, and an unproven High can never block. The words and the rule are in `src/agent/rating.mjs`, and the table is in [review.md](review.md#how-a-finding-gets-its-rating).
- `severity`: `critical`, `high`, `medium`, `low`, `info`. `confidence`: `high`, `medium`, `low`. The assistant can never write `confirmed`, and VSG never changes `confidence`: what a test showed is `review.reproduction`, and what it ran is `review.evidence`.
- `title` (at most 200 characters), `scenario`, `impact`, `fix`, `verify`: non-empty text.
- `citations`: 1 to 100 valid tokens. A finding with any invalid token is rejected as a whole. A token is valid for the review only when its file is part of the reviewed source (section 5, "Same source") and is not a test file: a file made after `vsg deep`, a dependency or a test cannot be evidence.
- `about` (version 3, optional): `security`, `money`, `broken`, `question` or `operations` (how the app is run: restarts, monitoring, backups; never High, and dropped when an attacker sets it off). `question` means that only the owner can say whether it is meant to be so: only the owner's recorded answer closes it, never a document or a guess. A High or Critical question waits (`ask`), a lesser one is listed under "Needs your decision" and holds nothing back.
- `attacker` (version 3, optional): `{ "who", "before", "gets" }`, plain text. `vsg review` asks for it for every High and Critical. `unstated: true` marks one that came without it; when the second look does not say it either, the finding is Medium.
- `noLimit` (version 3, optional): only for `missing-rate-limit`: how the code or a test shows that nothing limits attempts anywhere. Without it the facts count as `hardening`, except where the missing limit costs the owner money or uses up a shared limit.
- `warning` (version 3, optional): what the obvious repair could break. It is shown beside the repair.
- `reproduction`: `{ "type": "none" }`, with `"needs": "database"` when only a real database can show the flaw, or `{ "type": "test", "command": "...", "testFile": "...", "drives": "...", "target": "..." }`. `drives` is required in version 3: `app_code` (`target` is the app's file the test runs), `real_database` (`target` is one of the app's SQL files, loaded into an engine the test starts), `running_copy` (`target` is the app's file, reached by requests to a copy of the app the test starts on this computer) or `stand_in` (no `target`).
- `foundBy` (version 3, optional, written by `vsg review`): which reviewers reported it: `lead`, `second`, `gap`. The first two together make it "agreed", because those do not know of each other.
- `covers` (version 3, optional): up to 1,000 ids of VSG's own findings that are the same flaw. It joins the two only when both are about the same object or file.
- `nth` (version 3, optional): 1 to 5000, 2 or more for a second or later finding of the same kind on the same item that needs a repair of its own.
- `relatedTo` (optional): the id of an open finding of VSG's own checks. For a problem in the same code with a different or worse effect, or a different fix; never the same statement again (VSG cannot judge that). Any other id rejects the finding. The report shows it directly under that VSG finding, except that a must-fix or a High or Critical one is not moved under a finding that does not block; each then names the other.
- `alsoAffects` (optional): 1 to 20 `{ "item": "<inventory id>", "citation": "<token>" }`, other items the same flaw passes through and the one fix covers. Each must be a reviewable item other than `item`, and its citation must show that item's own code; otherwise the whole finding is rejected. Such an item is accounted for by the finding: its disposition may be `finding` listing it, and it cannot be `protected` while listed.
- `sameProblem` (optional, written by `vsg review` when it folds repeats): up to 1,000 entries for other reports of the same problem, each with that report's own title, items, citations and proof. An entry never causes the finding to be rejected. Its items count as accounted for, its test is run again, and the report lists its places under the finding.

One finding per fix, filed on the item where the missing check belongs.

**The same flaw from both sides.** After the verdict's rules are applied, a review finding and a finding of VSG's own are joined when they are of the same kind (for example a `client-trusted-value` finding and the `stripe-client-price` check), are at the same place (the line VSG points at is cited, or both name the same inventory item), and the review finding does not name the other in `relatedTo`. Both stay in `findings.json`: the one not shown carries `sameAs`, the one shown carries `alsoFoundBy`, and counts, the terminal and `report.md` count it once. The one shown is the must-fix, then the higher rated, then the one with the stronger evidence, so joining never changes the verdict. Accepted findings are never joined.

A finding's identity is `area`, `item`, `weakness` and `nth`. Rewording the title does not make a new finding. A second finding with the same identity in one file is rejected.

Weakness classes: `missing-authentication`, `missing-ownership-check`, `missing-role-check`, `cross-tenant-access`, `mass-assignment`, `client-trusted-value`, `missing-signature-verification`, `replay-or-duplicate-processing`, `injection`, `unsafe-output`, `secret-exposure`, `excessive-data-exposure`, `insecure-database-policy`, `insecure-storage-policy`, `unsafe-file-handling`, `server-side-request-forgery`, `open-redirect`, `prompt-injection`, `unsafe-model-output-use`, `weak-account-recovery`, `missing-rate-limit`, `insecure-configuration`, `business-logic-abuse`, `access-not-revoked`, `data-not-deleted`, `payment-state-not-verified`, `other`.

## 4. Reproductions and proof tokens

A reproduction is a test the assistant writes in the project's test folder. VSG runs its command without a shell, from the project root, with two extra environment variables:

- `VSG_PROOF_TOKEN`: a random one-time token made for this single command run.
- `VSG_PROOF_HELPER`: the absolute path of VSG's helper module.

The test must end by reporting one of three outcomes through the helper:

```js
const { reproduced, notReproduced, inconclusive } = createRequire(import.meta.url)(process.env.VSG_PROOF_HELPER);
// callAs(user) stands for your own few lines that call the real handler with fake request and session objects
// The control: the owner can read their own record. If this fails, the test decides nothing and says so.
if ((await callAs('user-a')).status !== 200) { inconclusive('control failed: the owner cannot read the record'); process.exit(0); }
const response = await callAs('user-b'); // user B asks for user A's record
if (response.status === 200) reproduced('user B read a record of user A');
else if (response.status === 403 || response.status === 404) notReproduced('user B was refused');
else inconclusive(`unexpected answer ${response.status}`);
```

The helper is a CommonJS file that loads nothing, so `require(process.env.VSG_PROOF_HELPER)` works in Jest (CommonJS and ES modules) and `createRequire` works in Vitest and `node --test`. `await import()` of its file address still works outside Jest. The brief gives a whole example for the runner the project uses.

The helper prints one line, `VSG-PROOF <token> reproduced`, `VSG-PROOF <token> not-reproduced` or `VSG-PROOF <token> inconclusive`, after a line break of its own, so unfinished output before it does not hide it. Tests in other languages print the same line themselves.

Run by hand, without `VSG_PROOF_TOKEN`, the helper does a dry run: it prints "Dry run", what the test would report, and no proof line. `VSG_PROOF_HELPER` is set only while VSG runs the test (`vsg report`, `vsg proof`). A test reads the helper from that variable and from nowhere else, so no path of one machine is written into the project; without it, it fails with one line that says to use `vsg proof`, and never skips. `vsg review` keeps its tests in `proofs/` of the output folder, with `.kept` after their names, and puts them into the project only while it runs them. For a dry run by hand the brief prints the PowerShell and POSIX commands that set the variable for that one run.

A command that is itself a shell or runs another command line is not run: `cmd`, `powershell`, `pwsh`, `sh`, `bash` and other shells, `env`, `xargs`, `wsl`, `sudo` and the like, and shell script files (`.cmd`, `.bat`, `.ps1`, `.sh`, `.vbs`, `.wsf`). Code typed on the command line is not run either (`node -e` or `-p`, `python -c`, `ruby -e`, `perl -e`, `php -r`, `deno eval`, `npm` or `npx -c`), so that the test is a file you can read. The result is "reproduction did not run", with the reason.

| What the command printed | Result | Effect |
| --- | --- | --- |
| one or more lines `VSG-PROOF <this run's token> reproduced` and no `not-reproduced` line for this token | `reproduced` | The problem was observed: a command the assistant wrote printed the proof line. When the test drives a `stand_in` the state is `shown-on-copy`, which is not an observation of the app |
| one or more lines `VSG-PROOF <this run's token> not-reproduced` and no `reproduced` line for this token | `not-reproduced` | The finding may be wrong, or the test may be. It keeps its severity and its confidence, and is listed under "Reported from code, test did not show it". A `stand_in` that shows nothing counts as no test |
| a line `VSG-PROOF <this run's token> inconclusive`, two different outcomes, or a run stopped at the time limit ("the test did not finish") | `inconclusive` | The test decided nothing. It counts for nothing and against nothing |
| anything else: no proof line for this token, only lines with another token, a crash before reporting, a syntax or import error | `did-not-run` | Shows nothing. The finding keeps its standing and the reason is shown |

**What a test drives.** VSG reads the test file and the helpers it imports. For `app_code` they have to name every part of the target's path outside whole-line comments. For `real_database` they have to name a database engine (`@electric-sql/pglite` or `embedded-postgres`) and the SQL file or its folder. When they do not, the test counts as a `stand_in`. In `vsg review` the assistant is not asked what its test drives: VSG works it out from the test's text and the cited files, by the same rule. A finding whose every cited line is SQL is shown only by a `real_database`. This finds a test that never touches the app. It cannot tell whether the test is fair, which the second look is asked to read for.

A proof line is a whole line. One leading `# ` is allowed, because `node --test` prints a test's output that way when it is piped. The exit code is never used to decide the outcome.

A command gets 90 seconds, and the helper ends a Node test after 55. When that time is over, or when the command ends and leaves programs running, VSG ends the whole tree of programs it started, on Windows as well. The brief gives Jest `--forceExit` and Vitest `run`, so that an open handle does not keep a finished test alive.

## 5. What `vsg report` checks, in order

1. **Same source.** The review belongs to this project and this source. If source files changed after `vsg deep`, the review must be redone. Test files (the same rule as the inventory, section 1; SQL under `supabase/` always counts as source), dependencies, build output and VSG's own output are not part of the reviewed source, so the assistant can add reproduction tests without making the review stale. A `spec/` or `fixtures/` folder of its own is source. Every file that holds an inventory item is also hashed on its own.

   `vsg deep` also records a fingerprint of what its own checks found. If `findings.json` in the output folder no longer holds that (edited, emptied, or written by an older VSG), the result is incomplete: run `vsg deep` again.
2. **Policy lock.** `vsg.accept.json`, `vsg.config.json` and `vsg.rules.json` are hashed when the brief is written. If one changed, the result is incomplete and the changed file is named. The owner reruns `vsg deep` to accept the change, or runs `vsg rules` when only `vsg.rules.json` changed.
3. **File shape.** Schema version 3 (or 2), no `verdict` field, all fields as above.
4. **Citations.** Every token is checked against the source.
5. **Findings.** Accepted or rejected one by one, with the reason.
6. **Second look.** Each outcome is accepted or rejected, with the reason (section 9).
7. **Dispositions.** A disposition that names a rejected finding is told why that finding was rejected. Accepted or rejected one by one against an inventory that `vsg report` builds again from the source (the inventory file in the output folder is for the assistant to read and is not trusted). Every reviewable inventory item must end up accounted for.
8. **Reproductions.** Run for accepted findings, most severe first, at most 40, each with its own proof token.

## 6. Coverage and verdict

- A rejected finding is not counted as a finding, and it keeps the review unfinished: the coverage entry `review:findings` (code `findings-rejected`) is not run, so the verdict is `INCOMPLETE` in `vsg deep`, `vsg review` and `vsg report` alike. The entry says whether VSG could use some of the findings or none. Other entries VSG could not use do the same as `review:entries` (code `entries-rejected`). The gate also refuses a pass for any coverage entry with `rejected` above 0.
- `report.md` lists each one under "Parts of the review file VSG did not accept". The terminal says first that the review file was not accepted and how many problems there are (a missing disposition counts as one), says each cause once with a count and at most three examples, and does not repeat the list under "Did not run" or "Next". `findings.json` and `--json` carry the same as `reviewProblems`.
- One coverage entry per review area that has at least one reviewable item: `review:<area>`. It is complete only when every item in the area has an accepted disposition. Otherwise it is not run, with the unaccounted items listed, and the verdict is `INCOMPLETE`. A `not_checkable` table counts as answered: the area is complete and the report lists the table as not checked.
- The report has a section "Reported from code, test did not show it" for every finding whose test did not show it, most severe first, and, for a review by hand, lists under "Judged by your assistant" every `protected`, `has_findings`, `not_applicable`, `not_checkable` and `disputed` answer. An item counts once, however many areas it belongs to.
- A review file with an empty `dispositions` list never completes an area that has items, even when it has findings.
- The expert review is part of a Deep check. `requiredChecks.remove` cannot take `agent-review` out of a Deep or release run: VSG says it ignored the setting, and without a review the result is incomplete. For the Quick level, use `vsg scan`.
- What a review finding does is decided by one table, `REVIEW_POLICY` in `src/core/review-policy.mjs`, over separate facts: severity, the reviewer's confidence, the outcome of its test, the second look, whether it has a `rating`, and where its rule stands. [review.md](review.md#what-blocks-what-waits-and-what-asks-you) prints the table, and a test keeps the two equal.
- Every state the gate reads is a field: `degraded: true`, `code`, `unread`, `rejected`, `scope`. The English in `reason` and `title` is for people. A test replaces every such text and gets the same verdict.
- After `vsg review` the result says how many listed entry points and tables the assistant read, how many it only searched, and how many VSG had to send back (`counts.reading` in `--json`). After a review by hand it says how many `protected`, `has_findings`, `not_applicable`, `not_checkable` and `disputed` answers rest on the assistant's judgment. `--json` has that number as `restsOnAssistant`.
- A high or critical finding that waits for the owner's decision is listed under "Needs your decision", in the terminal, in `report.md` and as `needsDecision` in `--json`. One closed by an owner's rule has `status: "accepted"` and `closedByRule: true`, and is named in the result.
- `limits` in `findings.json` and `--json` holds what this run did not review, as entries with a `code` and numbers. The last lines of the result are written from it.
- A high or critical review finding that no test showed and that does not block is listed apart from the other findings, in the report and in the command output, so a pass never hides it. `vsg report` also prints the findings whose test did not show them in their own list, with the High and Critical ones called out.
- A review finding's "Where" is its first citation; its identity follows the inventory item. The assistant's own id is shown beside VSG's (`VSG-1a2b3c4d (your assistant's F2)`).
- The terminal, `report.md` and the evidence of a review finding say how far it was proved in the same phrases: "Observed in an isolated test of your code (some services simulated)", "Observed with a local database and your rules", "Observed in a running local copy", "Reported from code, no test" (with "its test did not run" when there was one), "Reported from code, test could not decide", "Reported from code, test did not show it", "Reported from code. A test showed it only on a copy your assistant wrote, not on your app" ("... only on a copy of your rules, not on your database" when every cited line is SQL), and for such a finding without a test one line that says only a real database can show it. The list is ordered by proof: a test of the app, VSG's own check, a test of a copy, cited code, a pattern. `report.md` adds that VSG checked that the cited lines exist. Review findings carry `evidenceType: "assistant-review"`, their citations, weakness class, inventory item and reproduction state.

## Running the review from a command

`vsg deep --agent-command "<command>"` runs a command that does the review, or set `{ "agentReview": { "command": "..." } }` in `~/.vsg/settings.json` (`$VSG_HOME/settings.json`). The command line wins. VSG prints the command before it runs it. A command named in the project's `vsg.config.json` is never run: a file in the project must not decide what runs on your computer. VSG says when it ignored one. A settings file inside the project is ignored the same way.

## 7. Hard stops

These must never happen. Each has a test.

1. A finding accepted with an invalid citation.
2. A pass with an unaccounted inventory item.
3. A finding marked observed without this run's proof token.
4. A pass with a finding VSG could not use.
5. A rule marked `owner_recorded` that the owner did not answer.

## 8. What this does not defend against

The review is written by the builder's own assistant on the builder's own machine. VSG checks what can be checked mechanically: that cited code exists and is unchanged, that every item is accounted for, that a confirmed finding was reported by a command the assistant wrote, and that policy files did not change. It cannot check that a note is true, that a test is honest, or that nobody deliberately rewrote files in VSG's output folder. An assistant that sets out to deceive can. The checks are there to stop the common failures: stopping early, citing from memory, and counting a broken test as proof.

## 9. `vsg review` and the second look

**Parts.** First look, questions to the owner (asked by VSG itself, no assistant), the reviewer, code not seen to be read (`gap`), known holes in packages, sorting out repeats, missing tests, second look. The default is one reviewer (`lead`). `--thorough` adds a second one of the same kind (`second`). Every part answers with JSON as its last message and cites lines as `<file>:<start>-<end>`, except the reviewer's first three messages, which are answered in plain words. VSG turns places into citation tokens, so a line that does not exist is refused at once.

**The reviewer** is one conversation of five messages: `first`, `again`, `questions`, `record` and `rest`. The first is a plain request to review the app (`playbook/review/first.md`) with a few lines about the app, the rules, and where tests go. It holds no list of the code, no result of VSG and no form for the answer. The second is "look again" and a check of the repairs. The third holds the fixed questions with the app's own entry points in them, what the log does not show as read, what it cannot tell, and VSG's own findings. `--fast` leaves the third out. The fourth asks for every problem and every suspicion of the whole conversation as an entry, numbered or not: title, kind (`about`), places, what happens, harm, repair, the four facts, the attacker, a warning about the repair, how sure, the rule, and the command of a test. VSG works out the inventory item, the area, the weakness class, what the test drives and what else is affected (`src/agent/filing.mjs`). The fifth is sent once in every run and asks whether anything that was mentioned is not in the entries. `method.passes[].parts` holds `{ "message", "ms", "cost", "turns" }` for each message.

**The count.** The third message asks for `Total: <highest number>`, and the record has a `count`. Each number from 1 to the higher of the two has to be in `problems` or in `withdrawn`. What is missing is asked for in the fifth message, by number. When it still does not come, the part is unfinished and `--resume` asks for the record again.

**One conversation.** With Claude Code the messages go to one running program (`--input-format stream-json`, no saved session). With Codex, and after `--resume`, a message is a fresh start with the first message and the answers so far. A message that runs out of time is interrupted, and the same conversation is asked for what it has; `limits` then gets a `review-time` entry.

**An assistant that declines.** An answer that declines, with nothing opened, ends the review: no other part is started, and `method.stopped` holds `{ "kind": "declined", "quote" }`. This goes for the first look and for the reviewer's first message. When the safeguard of a model provider ends the reviewer's first message after it has read files, the review ends with `"kind": "safeguard"`, and what had been reported is put into the form by one last run, or kept in its own words in `method.said`. The verdict is `INCOMPLETE`. A later message or part that is declined or stopped is not sent again: `limits` gets a `declined` entry with its name in `part`, the review goes on, and what only that part could have answered stays open.

**What was read.** VSG reads the assistant's own event log: files read with their line ranges, files a command printed, and the same for helpers. A listed item is read when its handler's lines, or its SQL statement, were shown. Lines that only a search showed are kept apart (`reading.searched`) and do not count, except for a table that is known only from the code that uses it. When the output was cut, or a helper's calls are not in the log, the item is "could not tell" (`reading.unclear`), never "left out". What no reviewer is seen to have read goes to a `gap` part, once more if that part leaves something, and then the item stays unanswered and the verdict is `INCOMPLETE`. When a log names no files at all (some Codex versions), the reviewer's own list of what it read is used and `basis` is `said`.

**Corrections.** What VSG cannot use is asked for again in a short extra message, twice at most. What was right in the last answer is kept, and the part is listed under `unfinished` when something is still wrong.

**Repeats.** Findings of different reviewers with the same weakness class and overlapping lines are one finding with both in `foundBy`. The sorting part is asked about the rest. VSG merges them with the highest of their ratings and all their citations, only when they are about the same item or cite overlapping lines, or when one repair is said to cover both, and only when the merged file has no new problem. The report lists every repeat taken out. When this part fails, the repeats stay.

**Missing tests.** Critical and High findings without a working test, at most 20, 4 to a part. A part that fails is not `unfinished`: its findings are reported without a test, with the effect section 6 gives them. Findings whose every cited line is SQL are not sent unless the project has a database engine a test can start. A finding left without a test has the reason in `reproduction.why` (`type` is `none`).

**Packages.** `packages` holds `{ "target", "answer", "reason", "citations" }`. `target` is the `VSG-...` id of an open known-hole finding. `answer` is `yes`, `no` or `cannot_tell`; the first two need citations that hold code. The part runs once, for at most 15 High or Critical holes in packages the app loads, is left out offline, and is never `unfinished`. `yes` sets `reachConfirmed` on VSG's finding, so a High hole blocks. `no` is shown as "Not reachable as used" and changes no verdict. `vsg report` works both out again from the review file each time.

**Who gets the second look.** Critical and High findings that one reviewer reported and no test showed are answered one by one. The others are read along: the part may correct their rating, their repair or the word on their test. VSG's own open questions that no reviewer settled are in it too, and so is every must-fix of VSG's own checks that no reviewer reported as well, with its repair. When a reviewer reported the same flaw, the second look judges that one entry, and its repair has to close both.

**What may hold a release back.** For every Critical and High finding with an attacker, those of VSG's own checks included, the second look says who attacks, what they need before, what they get, and gives four answers with citations, in `holds`: `reachable`, `steps`, `beyond` and `harm`, each `yes`, `no` or `cannot_tell`; `beyond` can also be `intended`. Texts beside them: `limits` (why not), `assumed` (what was taken for granted where the project does not show it), `check` (how the owner clears that) and `confirm` (how to see the problem by hand). Only a `no` or an `intended` with citations that hold code makes the finding Medium at most, also a Critical or one a test showed, and `review.holds` keeps the answers, the lines and the first rating (`was`). `cannot_tell` changes nothing, and `owner`, the word older files have, is read as that. `intended` makes it a question for the owner, except for a weakness that is wrong in any app (`wrongInAnyApp` in `src/core/review-policy.mjs`), where it is read as `cannot_tell`. A raise to High or Critical needs four answers, none of them `no`. No answers: `review.unanswered`, and the coverage entry `review:second-look` is not finished (code `second-look-open`). A finding of VSG's own on keys, packages or live results is not changed. `needs`, the one word older files have in this place, can still be read. Findings where nobody attacks (`who` is `by_itself` and no access or data of others is gained, or `gets` is `money_lost`) need no answers and never hold the verdict; `counts.business` counts the High ones as `money` and `broken`. `core_broken` is a core part of the app that works for nobody.

**State.** `agent/passes/` holds the brief and the accepted answer of each part, tied to this run and to the text of the brief. `agent/logs/` holds what the assistant printed. `--resume` checks each kept answer again before it uses it, and is refused when the source changed or when the kept state comes from another `METHOD` (the shape of the review, in `src/agent/review-run.mjs`).

**Outcomes.** `challenges` holds `{ "target", "outcome", "reason", "citations", "severity", "rating", "proof", "proofReason", "fix" }`. `fix` is a better repair, for when the one in the finding would do harm: it replaces the finding's `fix`, and the report says so. In `vsg review` the second look has to say for every Critical and High finding whether the repair is `ok` or does `harm`, and who uses that code today. A missing word is asked for once more. With `rating` (the four corrected facts) VSG works the level out itself. `"proof": "stand_in"` with a `proofReason` says that the test runs a copy: the state becomes `shown-on-copy` before the outcome is applied. `target` is a finding of this file or the `VSG-...` id of an open finding of VSG's own.

| Target | `upheld`, `unsure` | `refuted` (citations needed) | `rerated` (`severity` needed; citations needed to lower it) |
| --- | --- | --- | --- |
| A finding whose test of the app showed the flaw | stands | the finding stays, and the report says so | applies; a Critical is lowered to High at most, or to Medium when `holds` shows a missing fact |
| A Critical finding without that proof | stands | kept as High, or as Medium when `holds` shows a missing fact | lowered to High at most, or to Medium when `holds` shows a missing fact |
| Any other finding | stands | taken off the list of problems, kept in the report under "The second look" with the reason | applies |
| VSG's own finding marked "could not verify" that does not block | stays open | moved to "Checked by your assistant, not a problem" with the reason | rejected |
| A finding two reviewers reported independently | stands | kept with its rating, and the verdict is `INCOMPLETE` at best | applies |
| A finding of VSG's own code, Supabase, configuration or workflow checks | stays; a `fix` replaces its repair | with `"onPurpose": true` or `"notProblem": true` it no longer blocks and is listed under "Set aside, with the reason"; `vsg review` writes that only when the reviewer and the second look both said so, with lines. Rejected in a review by hand | applies, only downwards. Rejected in a review by hand |
| Any other finding of VSG's own (keys, packages, live results) | stands; a `fix` replaces its repair | rejected | rejected |

What a check itself said, before the second look, is kept in `raw/agent-review/own-as-checked.json`. The finding in `findings.json` holds the judged rating and repair only, with `judged`, `lifted` or `notReviewed` beside it.

**Effect on the verdict.** A refuted item of VSG's own never blocked and never made a result incomplete, so setting it aside changes no verdict. A check that did not run, a file VSG could not read and an earlier must-fix finding that is not resolved keep their effect. A High finding that is refuted no longer makes the verdict `INCOMPLETE`; it needs cited code, and the report lists it. The only other places where the second look can move a result towards a pass are a finding of VSG's own that both readers set aside and a rating that comes down, both with cited code and both listed. Nothing refuted is ever worded as checked by VSG.

An item whose only finding was taken off is `disputed`. The note gives both sides. An item where only VSG's own open question was refuted keeps the answer it had.

In `vsg review` the second look may also say that a finding is the same problem as another one in the review. The two are merged into the more serious one, and only when the merged file has no new problem.

## 10. Retest (`--compare`)

**What is kept.** `vsg deep --compare` and `vsg review --compare` keep an earlier answer, finding or outcome when the file of its item, every file it cites and every project file those import are unchanged. Any changed SQL file reopens every table, bucket and database function; a changed middleware file reopens every route and action; any change reopens the area items that name no files. VSG says how many were kept and how many files changed. By hand, the new `agent/findings.json` starts with them. A finding whose code changed is carried as `needs_review`: it stays open until the assistant has looked again or its own test shows that it is gone. An earlier review of another project, or one whose files VSG cannot match, is not used. In `vsg review`, when at most 40% of the listed items need a new look, the lead reviewer does it alone, also with `--thorough`. When nothing changed no reviewer starts. A finding is "cannot verify" only for the reasons below, never because the new review has not been written yet.


A finding from the review is called fixed only when all of these hold: the earlier run observed it with a test; a file it rests on (the item's file, a cited file, or a project file those import) changed between the two runs; VSG runs that same command again against the current code and it reports "not reproduced"; the new review accounts for the item the finding was about; and the new review reports nothing else from the assistant on that item. The assistant's new answer alone never makes it fixed. When the outcome changed and no such file did, it is "cannot verify" with the words "The result changed without a recorded repair. VSG cannot say it is fixed." A repair seen by a run that could not finish the retest is remembered (`repairRecorded`) for the next one.

The test is kept by content. When a finding is confirmed, VSG stores a fingerprint of the test file, of the other files the command names, and of the test files those import by relative path. If one is changed or gone, or the command does not name the test file, the finding is "cannot verify". So is a finding that had no confirmed test, or whose test now reports nothing. When the test still shows the flaw, the finding is still present and confirmed, whatever the new review says. A rating cannot be lowered between runs: the earlier rating stands for the gate unless the owner accepts the finding. An earlier must-fix or unproven serious finding that is "cannot verify" keeps the run `INCOMPLETE` until the owner records it. This does not cover a test that imports files by a computed path, or changes to a test runner's own configuration.

Text read from the earlier run is cleaned of control characters and line breaks before it is printed or written.
