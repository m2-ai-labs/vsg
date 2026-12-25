# The expert review (Deep level)

Automated checks can spot a leaked key or a table with no protection. They cannot tell whether one customer can open another customer's invoice, or whether someone can pay less than your price. That needs someone to read the code and think about who is allowed to do what.

In VSG's Deep level, your coding assistant does that reading, following a method VSG gives it. VSG then checks the assistant's evidence.

## What you need

- Your app's source code on your computer.
- Node.js 22.13 or newer, and VSG.
- A coding assistant that can read your files and run commands, such as Claude Code.

The review uses your assistant's time and usage, and a large app takes longer. VSG itself never calls an AI model. Your assistant reads your code, and most assistants send what they read to their AI company.

## The three steps

1. **Prepare.** In your app's folder, run `vsg deep` (from a VSG checkout: `node bin/vsg.mjs deep <your app folder>`). VSG runs its own checks, lists the routes, server actions, database tables and storage buckets it found, adds one item for each kind of handler it cannot list one by one, and writes a brief in `.vsg/agent/`. The result at this point is not final.
2. **Review.** Ask your assistant: "Follow the brief in `.vsg/agent/brief.md`." It goes through every item on the list, points to the exact lines of code behind each claim, and may write small tests that show a problem really happens. It saves its review to a file.
3. **Check.** Run `vsg report` (your assistant can run it for you). VSG checks the review and gives the result.

`vsg report` runs the test commands your assistant wrote, on your computer, from your app's folder. If you would not run your assistant's code unchecked, read those tests first.

## What the result means

| Result | Meaning |
| --- | --- |
| `BLOCKED` | There is at least one problem you should fix before you launch. |
| `INCOMPLETE` | Something was not checked, for example an item the review skipped. This is not a pass. The report says what is missing. |
| `PASS` | Nothing blocking was found by the checks and review that ran. It does not mean your app is secure. |

The first line of every Deep result says how many answers rest on your assistant's judgment, for example `31 answers rest on your assistant's judgment, which VSG did not check`. A Deep `PASS` means: VSG's own checks found nothing you must fix, every item on the list got an answer, the lines cited exist and hold code, and no serious problem was left unproven. It does **not** mean the items answered "protected" are protected. VSG cannot check that. An assistant that is wrong, lazy or misled can answer "protected" for an open route, and the result will still be `PASS`.

A problem your assistant found blocks when it is rated critical or high and its test showed it happening. A critical one without that proof also blocks, marked "needs confirmation". A high one without that proof does not block, but the result is `INCOMPLETE`: prove it with a test, fix it, or have the owner accept it. Medium and low ones are reported and change nothing.

Sometimes the assistant reports a problem, writes a test (a small program that tries to do the bad thing), and the test does not show it. The problem keeps its rating and is listed under "Reported, test did not show it". The code may be fine, or the test may be wrong, so check those by hand.

## "Judged by your assistant, not checked by VSG"

For each item your assistant may answer "protected" (the code stops the wrong people). For a question about the whole app whose problems are listed on particular routes or tables, it answers "has findings" and names them. For a question about the whole app, such as payments, it may answer "not applicable" (there is nothing to protect). VSG cannot tell whether that is right. The report has a section that counts these answers and lists each one with the assistant's reason. Read it, above all for the parts of your app that handle money or other people's data.

Some database tables and storage buckets are only named in your code. The rules for who may read them live in your database or hosting dashboard (the website where you manage the service), which VSG cannot see. The report lists them under "Could not be checked from the code". A PASS says nothing about them, so check each one in the dashboard.

## "Reported with a cited location, no test"

Your assistant described a problem and VSG checked that the code it points to exists, but no test showed the problem happening. It may be real. It may be a mistake. High and critical ones are listed separately so a pass does not hide them. Read them before you ship, and either fix them or ask your assistant to prove them.

A problem marked "Confirmed by a test VSG ran" means VSG ran a command your assistant wrote and it printed the proof line. VSG cannot tell whether the test was a fair one.

## When the review file is not accepted

If your assistant wrote something VSG cannot accept (a wrong citation, a missing item), `vsg report` says so first, with the number of problems, and says each cause once. Give that list to your assistant, let it correct the file, and run `vsg report` again.

## "Suggestions from your assistant, not findings"

A finding is something a person could do, and to whom: read, change, delete or spend something that is not theirs, get in without permission, or knock the service over. Your assistant may also note ways to make the app sturdier that lead to none of that, such as a missing security header. Those are listed apart. They are not counted or rated, they never change the result, and VSG does not check them.

## Accepting a risk is for the owner

A coding assistant must never create or edit `vsg.accept.json`. Only the owner of the project does. VSG records the name given in `approvedBy` and cannot confirm that a person wrote it. As a courtesy guard, VSG ignores an entry whose `approvedBy` is missing or is, as a whole, the name of a tool or a placeholder (such as `assistant`, `Claude Code`, `dependabot`, `me` or `owner`; a fuller name that only contains one of these, such as `Claude Monet`, is accepted). It also ignores one or whose `reason` is under 15 characters, and a PASS that rests on accepted must-fix findings says so in its first line.

Adding or changing a record in `vsg.accept.json` between two runs does not spoil the retest of other findings. An earlier must-fix finding that a valid record now covers reads "accepted by" or "checked by hand by" the approver, never "Fixed", and no longer keeps the run from passing. A record ignored under the approver and reason rules covers nothing.

## Limits

VSG can check that:

- the code your assistant points to exists and has not changed;
- every item on the list has an answer;
- a confirmed problem was reported by a test run;
- your VSG settings files did not change during the review.

VSG cannot check that:

- your assistant's judgment is right, or that a note saying "this is protected" is true;
- a test is honest;
- nobody edited VSG's output files.

An assistant can miss things, and one that set out to deceive could.

The list of items is also not everything in your app. What is listed one by one: Next.js routes, server actions, `getServerSideProps` pages and middleware (code that runs before a request is handled); SvelteKit, Nuxt, Astro and Remix handlers; Supabase Edge Functions (small server programs Supabase hosts); database functions that can be called over the internet; tables, views and storage buckets named in SQL, `config.toml`, Prisma or Drizzle schema files, or the code. Handlers registered in code (Express, Hono, Fastify, Koa, Python web frameworks), tRPC, GraphQL, Workers, Convex, Firebase rules and background jobs get one item per kind that names the files, so your assistant has to open them. VSG checks that it pointed to lines in the files (for handlers registered in code, in each file, up to 40), not that it looked at every handler inside.

Not listed: other pages and server components that load data, database triggers, servers written in other languages such as Go or Ruby, mobile and desktop screens, database libraries other than Prisma and Drizzle, and anything you set up by hand in a hosting or database dashboard. The assistant is asked to look at these too. For apps that handle money or sensitive data, a review by a security professional is still worth it. The exact rules are in [review-contract.md](review-contract.md).

## Fixing and testing again

1. Ask your assistant to fix the problems.
2. Run `vsg deep --compare .vsg`. This starts a new review of the changed code and remembers the earlier results.
3. Ask your assistant to update its review, then run `vsg report`.

VSG marks each earlier problem as fixed, still present or cannot verify, and marks new ones as new. It does not call something fixed just because it was not looked for. A problem your assistant found counts as fixed only when the test that confirmed it in the earlier run is run again, unchanged, and no longer shows the problem. A new answer of "protected" never does it. If the earlier problem had no confirmed test, or the test or a test helper it uses was changed or removed, it reads "cannot verify": check it by hand, and the owner can then record it in `vsg.accept.json`. The assistant also cannot lower an earlier rating.
