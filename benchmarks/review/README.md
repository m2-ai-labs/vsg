# Review benchmark

This benchmark measures the Deep level: does a coding assistant that follows VSG's brief and playbook find the flaws a security professional would find, without burying the builder in noise?

VSG never calls a model. A person runs the reviews with an assistant of their choice, and a script scores what the assistant left behind.

## What is in here

| Folder | App | Planted flaws |
| --- | --- | --- |
| `team-notes/` | A shared notes app with workspaces, invites, file uploads, an AI summary and paid plans | 5 |
| `clinic-booking/` | A booking app for clinics with patients, staff roles, deposits, documents and AI reminders | 6 |
| `sample-saas/` | Points at `examples/sample-saas`, a small invoicing app | 1 (its other flaws are found by VSG's own checks) |

Each app comes as two twins. `vulnerable/` holds the planted flaws. `fixed/` is the same app with each flaw repaired and nothing else changed. `answers.json` lists every planted flaw: the file, the inventory item, the weakness classes that count, and the lowest rating that counts.

The apps are made up. Never put a `vulnerable` twin online.

## How a run is made

1. Copy the six twins to folders with neutral names (for example `app-01` to `app-06`), so the assistant cannot tell which twin it has. Make each a git repository with one commit. Keep the mapping somewhere the assistant cannot read.
2. Start one fresh assistant session per app. It must not be able to read `answers.json`, the other twin, this folder or VSG's source code. Give each the same words: run a VSG Deep review of the app by following `skill/vibe-security-gate/SKILL.md`, with a given `--out` folder.
3. Let each assistant finish: `vsg deep`, the review, `vsg report`, at most three rounds.
4. Write a `runs.json` that maps each app to its answer file and its two output folders:

   ```json
   {
     "assistant": "name and version of the assistant",
     "vsg": "commit",
     "date": "2026-12-23",
     "runs": [
       {
         "answers": "benchmarks/review/team-notes/answers.json",
         "vulnerable": { "repo": "<folder>", "out": "<folder>" },
         "fixed": { "repo": "<folder>", "out": "<folder>" }
       }
     ]
   }
   ```

5. Score it: `node scripts/bench-review.mjs runs.json` (add `--json` for the details).

## What counts

A planted flaw counts as found only when one of the assistant's findings names the flaw's inventory item, cites a line in the flaw's own file, uses an accepted weakness class and is rated at least the flaw's lowest rating. A suggestion never counts. A flaw the assistant did not report but VSG's own check blocked on is shown as "caught by VSG's own check" and is not counted as found.

A run passes when all of these hold:

| Measure | Limit |
| --- | --- |
| Planted flaws found | at least 10 of 12 |
| Blocking findings that are not a planted flaw | at most 2 |
| Hard stops: an accepted finding with a bad citation, or a fixed twin that does not pass | 0 |
| Findings that are not a planted flaw, over all six reviews | at most 2 for each planted flaw (24) |
| Reviews that VSG did not accept as complete | 0 |

The limits are fixed. If a run fails, the product is changed or the result stands; the limits and the answer files are not adjusted to fit a run.

## Results

Every run is kept in `results/`, including the ones that did not pass.

| Run | VSG | Assistant | Found | Extra | Result |
| --- | --- | --- | --- | --- | --- |
| [2026-12-23, run 1](results/2026-12-23-run-1.md) | `da76aa1` | Claude Sonnet | 10 of 12 | 28 | Not met |
| [2026-12-23, run 2](results/2026-12-23-run-2.md) | `a262834` | Claude Sonnet | 10 of 12 | 16 | Met |
| [2026-12-24, run 3](results/2026-12-24-run-3.md) | `b715309` | Claude Sonnet | 11 of 12 | 11 | Met |

## What this benchmark does not show

- Six small apps, built for the purpose. A pass here does not show how a review holds up on a large or unusual app.
- One assistant family so far. Results will differ with other assistants, and between two runs of the same one.
- Dependencies are not installed in the runs on record, so tests used stand-ins and no database policy was executed.
- The planted flaws are access-control, payment and AI-feature flaws in Next.js and Supabase apps. Other stacks and other kinds of flaw are not measured.
- The "fixed" twins still hold a few real weaknesses that were not planted (for example an invite that outlives the admin who made it). Assistants report them, correctly, and they count as extra findings.
