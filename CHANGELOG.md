# Changelog

## 2.0.0-alpha.3 (2026-12-30)

Known limits of `vsg review` in this version, measured on real apps:

- Ratings still lean to caution. In one measured run two apps with nothing serious in them came out BLOCKED, each by one entry that rests on something the code does not show (how a provider is set up, what sits in front of a server). Read the entry: fix it, or answer it with `vsg rules` if it is meant so.
- On a large app `report.md` can still run to about 4,000 words, and a review takes 15 to 35 minutes of your assistant's time.
- The review uses the model your assistant picks by default. With the most capable model a review can cost several times more. `--model <name>` chooses another.
- The review has been measured with Claude Code on Windows only.

- Fixed: a review could end with an internal error, and no result, when the reviewer had left code unread and one of VSG's own checks reported on the same file.
- A limited problem holds a release back less often. The second look now has to say how much can really be lost and what keeps it there. Harm that a limit or a price keeps small, that the person could get or pass on in a rightful way anyway, or that you can switch off with little lost, is Medium at most. This never applies to a mistake that is wrong in every app, to harm that reaches everybody, or to taking over accounts or running code.
- A payment dispute now counts as ordinary use, like a declined card or a refund. A refund or dispute that leaves the buyer with what was sold is rated as money lost. A core part of the app that fails for everybody again and again can be High. A small loss of money is named by its title in `report.md`.
- The review asks one fixed question about bots and scripts: every form and address a stranger can call without signing in, and whether a script could use it without end. A limit set at your hosting provider or CDN cannot be seen from the code.
- `report.md`: other problems are named by the numbers in the report. A long report shows the first steps of each repair, keeps the by-hand steps in `report-details.md` and lists many packages by name only. Lines are no longer cut off with "...". "No test shows it" is now "Not yet shown on your app". Numbered repair steps are numbered once. A question for you is no longer worded as an assumed rule.

## 2.0.0-alpha.2 (2026-12-29)

Known limits of `vsg review` in this version, measured on real apps:

- Ratings lean to caution. An app with nothing serious in it can still come out BLOCKED, because a finding that an experienced reviewer would call Medium was rated High. Read the entry: fix it, or answer it with `vsg rules` if it is meant so.
- The opposite also happens: a real problem that loses money can be rated Low or Medium. Read the whole list and not only what must be fixed.
- On a large app `report.md` can run to about 5,000 words, and a review takes 15 to 35 minutes of your assistant's time.
- The review has been measured with Claude Code on Windows only. The Codex command line was used once, and its model declined the review.

- New command `vsg proof [id]`: runs the proof tests of the last review again and says in plain words whether each flaw shows. The report prints the line to copy. A proof test started without VSG fails and says so, and never skips.
- A problem that holds the release back and that no test shows says why, and how to see it by hand, in the report and in `vsg proof`.
- A review leaves nothing in your project: its tests are kept in the output folder.
- A security finding holds a release back when four facts are there: it can be done today, every step is in the attacker's hands, they gain more than they were entitled to, and the harm is serious. When the second look shows with lines of code that one is missing, it is Medium at most, also when it was Critical. What the project does not show lowers nothing: it is judged as such a set-up normally is, and the entry says what was assumed and what clears it. A mistake that is wrong in every app is never a question. When the second look did not answer, that is unfinished work.
- Problems nobody attacks (lost money, things that do not work, running the app) keep their rating and never hold the result. A sentence under the result counts the serious ones: how many lose money and how many do not work. Declined cards, refunds and saves that fail during a payment count as ordinary use, and a core part that works for nobody is High.
- `report.md` starts with what must be fixed before release, and only that is marked Fix. Then come serious problems nobody attacks, what is worth fixing in groups with the worst first, questions for you, and the titles of small security problems. The number in the first line is the number of entries that hold the release, with each package counted once. Commands, further places and dismissed findings are in `report-details.md`.
- A finding of a check and one of the reviewer are folded only when they are the same kind of weakness, and the reviewer's words are shown.
- Two new review questions: records that point at something in the wrong state, and updates or deletes that change nothing and still report success.
- `report.md` is now short: one line for each Medium. The full text of every finding, with the repair briefs, is in the new `report-details.md` beside it.
- Packages with known holes are one must-fix entry with a list. What VSG could not decide is listed under what the result does not cover. An entry that was set aside no longer carries a repair, in any file.
- The review keeps every problem the assistant numbers, however many there are. One flaw in many places is one entry with all its places.
- Tests that run during a review can connect only to your own computer. This covers Node programs. What they leave running is ended with the message or the test run.
- Ratings: lost money or a lost promised right in ordinary use is High. A money rule that bends only a little, a rare outage, and how the app is run are Medium at most. Everything you sell for free to anybody is Critical. The second look raises a missing extra limit only with a test or cited code.
- New command `vsg review`: the whole expert review in one command, done by the Claude Code or Codex command line you already have. The reviewer is one conversation of five messages: a plain request to review the whole app, "look again", fixed questions with your app's own entry points in them, a request to write everything down, and a last "is anything missing". VSG counts that every problem arrives, runs every test itself, and a fresh start tries to refute the serious findings and checks that no repair does harm. `--resume` goes on after a stop, and `--compare` keeps the answers about code that did not change. Review files are now schema version 3; version 2 files are still read.
- `vsg review --thorough` starts two reviewers who do not know of each other. A serious problem that both found can block without a second look. `--fast` leaves the questions out.
- An assistant that declines the review, or whose provider's safeguard stops it, is named with its own words and with what to use instead. VSG never asks twice. When only a later part is declined, the result names that part and the review goes on.
- The result says how long the assistant worked and what it says that cost, for each part and in all.
- Files that Claude Code leaves outside the project for a session VSG started are removed when it ends.
- The must-fix findings of VSG's own checks go through the second look with their repairs. One flaw seen by a check and by the reviewer is one entry, with the reviewer's repair.
- What VSG's own checks report no longer outranks the reviewer. The reviewer and the second look answer each must-fix. One that both call no problem, or open on purpose, no longer blocks and is listed with the reason. A lower rating and a better repair replace VSG's own. One that nobody answered says so.
- Everything the reviewer mentions becomes an entry, numbered or not: security, money, something that does not work, or a question for you. "Is this intended?" waits for your answer and is never dropped because a document says so.
- The report has a section "Money and things that do not work", and the review asks about promises, replaced quotes and payments, changed terms, a success that is none, and checks that live only in the browser.
- Every High and Critical says who the attacker is, what they need beforehand and what they get. One that cannot is Medium. So is a missing extra attempt limit, and a bug without an attacker whose loss is bounded.
- `vsg scan` reports actions and routes that must work signed out (asking for a password reset, sign-up, sign-in, a waiting list, a newsletter or contact form) as Medium, and says to limit them, not to ask for a sign-in.
- "Findings: N to fix" is now the same number as in the first line of the result.
- What needs somebody else's later mistake, what is only hardening, and what only sheer volume of requests does, is Medium at most.
- The result says how many of the listed entry points and tables your assistant really read, from its own log (a search does not count), and how many VSG had to send back. This replaces the count of answers that rest on its judgment, which stays for a review done by hand.
- One line for each part shows what it is doing while it works, with the files opened and the problems on its list so far.
- A test that does not end is stopped after 90 seconds at most, with everything it started, on Windows too, and reads "the test did not finish".
- Tests run with the runner your project really has: Vitest or Jest under npm, pnpm, yarn or bun, also inside a package of a workspace, or Bun's own. When the packages are not installed, VSG says so with the one command that repairs it.
- A reviewer that runs out of time is asked for what it has, in the same conversation, and the result says so.
- `vsg review` asks the owner up to eight short questions about the rules it had to guess (what is paid, who may see or change what), each with the guess to confirm or correct. The answers are kept in `vsg.rules.json` and used by every later part. `--no-questions` skips them, and nobody is asked without a terminal. New command `vsg rules` shows the rules, asks what is open and works the last result out again.
- Every review finding names the rule it rests on and whether you, your documents or a guess stand behind it. A serious finding that rests on a guess about your business waits under "Needs your decision" (`INCOMPLETE`). A rule you recorded can close a finding, with a visible note.
- A review file with a finding or entry VSG could not use is never a pass, also when it could use none of them.
- "Fixed" needs a change in the code behind the problem. A test that gives another answer on the same code reads "The result changed without a recorded repair. VSG cannot say it is fixed."
- What a test showed is kept apart from how sure the assistant was. Results say "Reported from code", "Observed in an isolated test of your code", "Observed with a local database and your rules" or "Observed in a running local copy". Tests can report `inconclusive`. One table in `docs/review.md` says what blocks, waits or asks.
- A place whose only reported problem was refuted is "disputed", not "protected".
- The report names the assistant and model of every part when they differ.
- The last lines of a result say what was not reviewed, and every size limit that was hit.
- Checks report reduced coverage with a `degraded` field. No verdict depends on the wording of a message.
- The review no longer lets the assistant pick a rating. It states who can do it, what they get, how much and how often, and VSG works the rating out. The report shows those facts. The second look can correct them, up or down.
- A High finding that the second look upheld, and that the assistant was at least fairly sure of, now has to be fixed before launch, also without a test. Before, it only kept the result from being a pass.
- A proof test has to run the app's own code, or its own rules in a real database. A test of a copy the assistant wrote is shown as weaker and confirms nothing. A flaw only a database can show says so in one line.
- `vsg review` does not ask for suggestions. What a reviewer believes is wrong is a finding with a rating, or it says in words why it is not. A review done by hand shows at most 8.
- For High and Critical holes in packages the app loads, `vsg review` asks whether the app reaches the broken part. A cited yes makes a High hole a must-fix. A cited no is shown and unblocks nothing.
- Repeats of one problem are folded into one entry even when they are on different items or have their own tests. Every place stays listed under it. A repeat that is not folded is counted and the report says why.
- Express routes are listed one by one, with mount prefixes and middleware. Routes of Fastify, Hono, Koa and NestJS are not listed, and the result says so.
- The first line of a result is one short sentence; the rest follows on lines below it. Package advisories are counted apart from problems in your own code.
- `secret-keys` reads the whole git history in parts, not only the last 2,000 commits. What it could not search is named, with what to run.
- `vsg review --assistant auto` takes Codex only when Claude Code is not installed.
- Codex on Windows can read the project again, a run in which it refused a command is not accepted, and a Codex that is too old for the model is named as such. Codex can read `.env` and key files, and has not yet been tried with a real Codex; `vsg review` says so before it starts it.
- A flaw that both the review and one of VSG's own checks found is listed once, and says both found it.
- The result says how many items the second look set aside, and where the report says why.
- Results and the README now point at `vsg review` first; `vsg deep` and `vsg report` stay as the way to do the review by hand.

Verdicts and exit codes are unchanged. What changed in which findings block, and in what a result shows:

- A hole that attackers are known to use still blocks wherever the package is, as before. A Critical hole in a development-only package does not block and is listed first under "Update when you can".
- Otherwise a known hole in a package now blocks only when the app loads the package (or VSG cannot tell) and the hole is rated Critical. A High hole with a fix no longer blocks. Every hole is still listed, under "Update when you can" when it does not block. Malicious packages still always block.
- The two dependency checks give one finding per package version.
- The terminal result and the report start with what to do first.
- A Deep run that still waits for the review says `NOT FINISHED` on its first line.
- New `vsg.config.json` entry `generatedFiles`: files a tool wrote that are too large to read. Every result names them as your own statement.
- `vsg setup` says how much it will download before it starts.
