# The expert review (Deep level)

Automated checks can spot a leaked key or a table with no protection. They cannot tell whether one customer can open another customer's invoice, or whether someone can pay less than your price. That needs someone to read the code and think about who is allowed to do what.

In VSG's Deep level, your coding assistant does that reading, following a method VSG gives it. VSG then checks the assistant's evidence.

## What you need

- Your app's source code on your computer.
- Node.js 22.13 or newer, and VSG.
- A coding assistant. `vsg review` can start Claude Code or Codex for you, when its command line is installed and signed in. **Codex support has not yet been tried with a real Codex** (it is tested against a stand-in), and Codex can read your `.env` and key files during a review; see below. Any other assistant that can read your files and run commands works by hand.

The review uses your assistant's time and usage, and a large app takes longer. VSG itself never calls an AI model. Your assistant reads your code, and most assistants send what they read to their AI company.

## One command: `vsg review`

In your app's folder, run `vsg review` (from a VSG checkout: `node bin/vsg.mjs review <your app folder>`). VSG runs its own checks, then starts your assistant for the review, checks every answer, runs every test itself, and prints the final result. You copy nothing and edit nothing.

| Part | What happens |
| --- | --- |
| First look | Your assistant spends a few minutes on what the app is for, what in it is worth protecting, who uses it, and which rules it seems to follow. |
| Your answers | A few short questions to you about the rules it had to guess. See [Whose rule is it](#whose-rule-is-it). |
| The reviewer | One conversation about your whole app, in five messages. **First** a plain request, the way an experienced person would ask: act as a senior security engineer, review everything, prove the serious things, number what you find ([first](../playbook/review/first.md)). VSG adds only what the assistant cannot know: a few lines about the app, your rules, and where tests go. |
| Look again | **Second**: look again for what you missed, correct what you got wrong, and check that no repair breaks something that works today ([again](../playbook/review/again.md)). |
| Questions | **Third**: 23 groups of fixed questions that each need an answer, from signing up to building and running the app, with the names of your own routes and tables in them ([questions](../playbook/review/questions.md)). They follow the chapters of OWASP ASVS, a public standard for checking apps, and the ways a business is cheated. One of them is about bots and abuse (see [Bots and scripts](#bots-and-scripts)). The last five are about money and about things that do not work: promises the code does not keep, old quotes or payments that still work, terms that change, a success that is none, and checks that live only in the browser. With them come the entry points that the assistant's log does not show as read, and what VSG's own checks found, each to confirm or to set aside with a reason. |
| Write it down | **Fourth**: every problem and every suspicion from the whole conversation, in a form VSG can check. Each says what kind it is: security, money, something that does not work, how the app is run, or a question for you. One flaw in many places is one entry with all its places. |
| Is anything missing | **Fifth**, a short one: is there anything you mentioned that is not in the entries? VSG also counts: when the assistant says it has 14 problems and 13 arrive, it asks for the missing one. There is no limit on how many there may be, and a number that never gets an entry counts as unfinished work. And it asks for an answer to each must-fix of VSG's own checks that got none. |
| Code not seen to be read | Only when VSG's list still holds something that no reviewer is seen to have read. A fresh start reads just that. |
| Package holes | Only when VSG found a High or Critical known hole in a package your app loads: does your app use the broken part, with something an attacker can choose? Left out offline. |
| Missing tests | Only for a serious problem that came without a test that works. |
| Second look | A fresh start, which has not seen the reasoning, tries to show that each serious problem is wrong. For every Critical and High it says who the attacker is, what they need beforehand and what they get today. It reads the tests for fairness, and asks of each repair whether it would break something people rightly do or open another hole. It does the same for what VSG's own checks decided, ratings included, and for what they could not decide. |

- **`--thorough`.** Two reviewers work side by side, each in a conversation of its own, and neither knows of the other. What both report is one problem with two finders. This takes about twice as much of your assistant's plan or credit.
- **`--fast`.** Leaves the questions out. It is done sooner and finds less.
- **Time and cost.** For a middle-sized app, expect half an hour to an hour. A small one takes less and a large one more. It uses your assistant's own plan or credit. The result says how long your assistant worked and, when it tells VSG, what that cost.
- **While it runs.** One line for each part shows what it is reading or testing right now, how many files it has opened and how many problems are on its list.
- **Stopping.** Press Ctrl+C. What is done is kept in `.vsg/agent/passes/`. `vsg review --resume` goes on from there. If you change your app's code in between, or an older VSG started the review, start again without `--resume`.
- **Mistakes.** When VSG cannot use something in an answer, it says what and why, and asks for a correction in the same conversation. What was right stays. A part that still fails is named in the result, and the result is not a pass.
- **When the assistant will not do it.** Some assistants or models decline to review code for security, and some model providers stop such a review half-way. VSG never asks for the same thing twice. When the first look or the reviewer's first message is declined, there is no review: VSG starts nothing more, and the result is `INCOMPLETE`. It names the assistant, quotes what it said, and says what to use instead. What had been reported by then is kept. When a later part is declined, such as writing a test, VSG notes "the assistant declined this part" under what the result does not cover, and goes on with the rest.
- **Time limits.** First look 4 minutes. The reviewer's first four messages 20, 10, 10 and 6. Code not seen to be read 10, package holes 8, missing tests 10, second look 10. A reviewer that runs out of time is stopped and asked, in the same conversation, for what it has. The result says so.
- **Tests that hang.** A test that does not end by itself is stopped after 90 seconds at most, with every program it started. When a message of the review or a test run ends, VSG ends every Node program that its tests left running. The result then says "the test did not finish". That counts for nothing and against nothing.
- **One flaw, one entry.** When your assistant and one of VSG's own checks report the same flaw, it is listed once, with the stronger evidence, and says both found it. `findings.json` keeps both records.
- **Two at once.** A second `vsg review` for the same project is refused while one runs.
- **Logs.** What the assistant printed is in `.vsg/agent/logs/`, with secrets VSG recognises taken out.

Options: `--thorough` for two reviewers; `--fast` to leave the questions out; `--assistant auto` (the default: Claude Code; Codex only when Claude Code is not installed), `claude`, `codex` or `manual`; `--model <name>` for the model your assistant should use (use the strongest one you have); `--resume`; `--no-questions` to skip the questions to you; `--out <folder>`; `--compare .vsg` to test again after fixes. With `manual`, or when no assistant is found, VSG prepares everything and prints the one thing to do next.

### Exactly what your assistant may do

VSG never turns off your assistant's permission checks. It starts it in a mode where anything not listed here is refused without asking.

| | Parts that only read (first look, package holes, sorting, second look) | Parts that also write tests (reviewers, code not seen to be read, missing tests) |
| --- | --- | --- |
| Read and search the project | yes | yes |
| Write files | no | only in the proof folder: `test/vsg-proofs/`, or the same folder inside the test folder your app already has. Each reviewer has a folder of its own in there, and cannot read the others' |
| Run commands | Claude Code: no. Codex: commands that only read, inside its read-only sandbox | Claude Code: your project's test runner ([which one](#which-test-runner)) on files in the proof folder, and commands that only read, such as `cat`, `grep`, `find` and `git ls-files`. Claude Code itself decides which commands only read, and refuses the rest. Codex: commands inside its sandbox, with no network and no writing outside the proof folder |
| Start helpers of its own (subagents) | no | Claude Code: the reviewers may, with the same limits. Codex: no |
| Web, connected tools, plugins, your own assistant settings and hooks | no | no |

The assistant gives its answers as text. VSG writes them to `.vsg/agent/`, so the assistant needs no permission to write there.

**What is kept.** The reviewer's conversation lives only as long as the assistant's program runs. VSG keeps that program open between the messages and ends it afterwards. The assistant is told to save no session. Claude Code still leaves a few files outside your project for each session: large outputs of commands, which can hold pieces of your code, and small state files. They are in `~/.claude/projects/`, `~/.claude/session-env/` and the `claude` folder of your computer's temporary files. VSG removes those of the sessions it started, by their id, when each program ends, also after an error or Ctrl+C. When VSG itself is killed or the computer goes off, they stay. What VSG keeps is in `.vsg/agent/`: the briefs, the answers, the list of files each part opened, and the logs (which files were opened and which tests were run, not their contents, with secrets VSG recognises taken out). When a review is resumed, and with Codex, there is no conversation to go on with: a fresh start gets the first message and the answers so far. Each part's cost, number of turns, time and session id, as the assistant reports them, are in `findings.json` under `judged.method.passes`.

Claude Code is started with `-p --output-format stream-json --verbose --permission-mode dontAsk --restricted --safe-mode --strict-mcp-config --no-session-persistence --tools Read,Grep,Glob`, and for the reviewers also `--input-format stream-json`. For parts that write tests the tools are `Read,Grep,Glob,Edit,Write,Bash`, for the reviewers also `Agent` (helpers) and `TodoWrite` (its own to-do list). `--allowedTools` names these, and for writing and running only `Edit(<proof folder>/**)` and `Bash(<test runner> <proof folder>/*)`. Commands that only read need no entry: Claude Code allows them by itself, on purpose here, because a reviewer who can use `grep` finds more. `--disallowedTools` always refuses reading `.env` files and private key files, editing `vsg.accept.json`, `vsg.config.json` or `vsg.rules.json`, and every connected tool (`mcp__*`). For these parts VSG also sets `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`, which keeps your assistant's own keys away from the commands it runs, `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1`, and a limit of 90 seconds for each command.

Codex is started with `exec --sandbox read-only --ephemeral --ignore-user-config --ignore-rules --skip-git-repo-check`, with `approval_policy="never"` (anything that would need approval is refused), web search, apps, hooks and helper agents off, and your project's `AGENTS.md` not loaded as instructions. `--ignore-user-config` is what keeps your own settings and connectors (for example GitHub) out of the run; VSG also tells Codex to read only the project folder on your computer. On Windows VSG adds `windows.sandbox="unelevated"`, without which Codex refuses every command. A run in which Codex refused a command is not accepted, and neither is an answer that cites a file or line that is not in your folder. If your Codex is too old for the model, VSG says so: update it, or pick another model with `--model`. For proof tests the sandbox is `workspace-write`, the only folder it can write to is the proof folder, and the network is off.

**Secret files.** With Claude Code, `.env` and private key files are refused for its file tools and for shell commands that name them, also in helpers. VSG tried this with a real Claude Code: `cat .env`, `cat .en*`, `grep KEY .env.local` and a search through the whole folder were refused. It is not a sealed box. A secret in a file with another name, or in your git history, can still be read. `vsg review` says so before it starts. Codex's sandbox limits writing and the network, not which files it can read, so Codex can read `.env` and key files and VSG cannot stop that. `vsg review` says that too. Codex support has not yet been tried with a real Codex.

### What a test may reach

A test that VSG or your assistant runs may connect only to your own computer. A connection to anything else fails with "VSG refused a connection", so that no test reaches your real payment service, mail service or database. A test has to replace those with a stand-in.

VSG does this with a small file that every Node program loads first (`NODE_OPTIONS=--require .../proof-guard.cjs`). It refuses connections and name lookups that leave the computer. It also ends the program after 100 seconds, and leaves its process number in `.vsg/agent/running/` or a temporary folder, so that VSG can end it afterwards. Your assistant's own program is left alone, because it has to reach its service. With it go four settings that name that folder, the time and the assistant's program (`VSG_PROOF_RUNNING`, `VSG_PROOF_LIMIT_MS`, `VSG_PROOF_ASSISTANT` and `NODE_OPTIONS`).

It is a guard against accidents and not a wall. It does not cover programs that are not Node (Python, Bun, a database engine, a browser), compiled add-ons that open connections themselves, or a test that removes the setting on purpose. Such a program is ended only when it was started directly by a program VSG watches. A service on your own computer that passes requests on, such as a local proxy or a local Supabase, can still be reached.

These options are described in the official documentation: Claude Code [CLI reference](https://code.claude.com/docs/en/cli-reference), [running without a screen](https://code.claude.com/docs/en/headless), [permissions](https://code.claude.com/docs/en/permissions), [permission modes](https://code.claude.com/docs/en/permission-modes) and [environment variables](https://code.claude.com/docs/en/env-vars); Codex [non-interactive mode](https://learn.chatgpt.com/docs/non-interactive-mode) and [configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference). VSG checks that your version knows the options before it starts, and says so when it is too old.

**What this does not protect you from.** A proof test is a program. Your assistant writes it and runs it, and VSG runs it again, on your computer, with your rights. The limits above decide which files the assistant may write and which command it may start, not what the test does once it runs. Text in a project can try to mislead an assistant. Do not run `vsg review` on code you do not trust. You can read the tests afterwards. When the review ends, VSG takes them out of your project and keeps them in `.vsg/proofs/`, with `.kept` at the end of their names so that your own test run does not pick them up. It removes only files that were not there before. Started without VSG, such a test fails with one line that says to use `vsg proof`.

## See a flaw for yourself: `vsg proof`

In your project folder, run `vsg proof` to run every test of the last review, or `vsg proof VSG-1a2b3c4d` for one problem. The report prints the line to copy, in the way you started VSG. VSG puts the tests in place, gives them what they need, limits their time, lets them reach only your own computer, and says in plain words what happened:

- "The flaw shows." The bad thing still works.
- "The flaw did not show in this run." It is repaired, or the test does not fit the code any more.
- "The test could not say.", with the reason.
- "There is no test.", for a problem that holds the release back, with the reason and how to see it by hand.

Run it before and after a repair. It changes no result: `vsg review --compare .vsg` does that. The exit code is 1 when a flaw shows, 0 when none does and 2 when a test could not say or there was none to run.

## By hand, in three steps

1. **Prepare.** In your app's folder, run `vsg deep` (from a VSG checkout: `node bin/vsg.mjs deep <your app folder>`). VSG runs its own checks, lists the routes, server actions, database tables and storage buckets it found, adds one item for each kind of handler it cannot list one by one, and writes a brief in `.vsg/agent/`. The result at this point is not final.
2. **Review.** Ask your assistant: "Follow the brief in `.vsg/agent/brief.md`." It goes through every item on the list, points to the exact lines of code behind each claim, and may write small tests that show a problem really happens. It saves its review to a file.
3. **Check.** Run `vsg report` (your assistant can run it for you). VSG checks the review and gives the result.

`vsg report` runs the test commands your assistant wrote, on your computer, from your app's folder. If you would not run your assistant's code unchecked, read those tests first.

## Bots and scripts

One fixed question makes the reviewer look at every form and address that a stranger can call without signing in: sign-up, sign-in, password reset, contact, newsletter, invite, and anything that sends an email or a text message or calls a paid AI or other paid service. It reports where a script could do this without end: no bot check that the server enforces, no rate limit (a cap on how many calls are accepted in some time), or a limit that is kept only in one server's memory or only in the browser.

Such a gap is usually Medium. It can be High when each call costs you real money, or when passwords or codes can be guessed without end.

What the review cannot know: a limit or bot filter set at your hosting provider, at a CDN (the network in front of your site) or inside your sign-in service does not show in your code. It also does not watch your live site, so it cannot say whether bots are using your app today.

## Whose rule is it

A security engineer you hire starts by asking what your app is meant to do. What is paid? Who may see or change what? What should a refund undo? Code cannot answer that. So VSG keeps every rule with where it comes from:

| Where it comes from | What it means |
| --- | --- |
| `owner_recorded` | You answered the question yourself. Only you can write this. VSG refuses it in anything your assistant writes |
| `documented` | Your app's own documents, prices page or tests say so, with the lines |
| `inferred` | Your assistant guessed it from the code |
| `unknown` | The code points both ways |

After the map, `vsg review` asks you about the rules it had to guess: usually five questions, never more than eight, the ones that matter most first. Each comes with the guess. Press Enter when it is right, type `n` when there is no such rule in your app, or type the right rule in your own words. `s` skips one and `q` skips the rest. After two minutes without an answer VSG goes on with its guesses.

Nobody is asked with `--no-questions` or `--json`, on a build server, or when there is no person at the terminal. Then every rule keeps the name "assumed".

Your answers are saved in `vsg.rules.json` in your project. Later reviews read them and do not ask again. `vsg rules` shows the rules, asks what is still open, and works the last result out again without starting your assistant. Only you should change that file. When it changes during a review, VSG stops and asks you to run `vsg rules` and confirm the answers are yours.

Each finding names the rule it rests on:

- **A rule almost every business holds** (paid things need a payment, customers cannot read each other's data). The finding counts as usual. When the rule is a guess, the result says so: "VSG assumed ... If that is wrong, say so and this goes away."
- **A guess about your business in particular** (is this export only for the paid plan?). A High or Critical finding goes under "Needs your decision". It does not block, and the result is `INCOMPLETE` until you answer. A test does not change that: a test shows that something happens, not that you did not want it.
- **You said the app is meant to work this way.** The finding is closed, and the result says so in a line of its own.
- **You corrected the rule.** The finding waits until `vsg review` has judged the code by your rule.

Your answer cannot close everything. Another customer's data in a stranger's hands, a takeover of an account, or a mistake that is wrong in every app (such as text from a visitor that changes a database query) stays a finding. If you want to live with it, accept it as the owner.

## How a finding gets its rating

Two assistants can find the same flaw and call it different things. So your assistant does not choose the rating. It states four facts, and VSG works the rating out from them. The same facts always give the same rating.

| Fact | What it says |
| --- | --- |
| Who | who can do it: a visitor, any account, an account with a special right, only somebody in an unusual situation, nobody until somebody else chooses to do something wrong, or nobody at all (it goes wrong by itself) |
| What | what they get, for example other customers' data, paid goods, or your money spent at an outside service, real money or a promised right that is lost, a core part of the app that works for nobody, or nothing direct today (the repair only makes the app sturdier), or a real limit that everybody shares used up, or a stop by sheer volume of requests |
| How much | everybody's, some people's, or next to nothing |
| How often | without a limit, each time in ordinary use, a few times, or once |

| Rating | When | Example |
| --- | --- | --- |
| Critical | A visitor or any account gets everybody's data or money, gets everything you sell without paying, takes over accounts, or runs code on your server | Any signed-in user reads every order by counting up the id |
| High | A visitor or any account gets paid goods without paying, changes their own plan, credits or role, spends your money or sends their own words without a limit. Also a serious harm that reaches only some people, or needs a special right. Without an attacker: ordinary use (a checkout, a renewal, a refund the app issues) loses real money or a promised right every time, or a core part (sign-up, the pages, the mail) does not work for anybody | A user sets their own plan by adding it to the request that saves their profile |
| Medium | It needs something unusual, is limited in size, goes wrong by itself for some people, or is abuse that costs little | A button that sends your app's own fixed email can be pressed without end |
| Low | A real but small effect | The sign-in page tells whether an address has an account |

**What is never more than Medium:**

- A problem that needs another failing first: a later mistake by somebody else, a leaked secret, an administrator who acts wrongly.
- One where a signed-in user could only write more than they should, with no harm to other customers and no money lost.
- A missing limit on attempts in your app. Your sign-in service often has a limit of its own. It is High only when the assistant says what an attacker gets although the sign-in service has its limits, with the code that shows it. A test with a simulated sign-in service is not enough. This binds the second look too. A missing limit on something that costs you money for each call is another matter, and can be High.
- A bug that nobody uses against you and that harms only the person who runs into it, by an amount that ends there, such as one lost credit. It is High when your own loss has no end, or when ordinary use loses real money or a promised right every time, such as a promised refund that does not exist.
- An outage that nobody causes on purpose and that needs a crash or a rare failure.
- Money lost after an exception at a provider, such as a long outage, unless what is lost in all is serious for the whole business. A declined card, a refund, a payment dispute and a save that fails in the middle of a payment are no exceptions. The measure is a business with a few hundred payments a month: what it sees in most months is routine. Money lost in routine events is rated by what it adds up to.
- How the app is run: restarts, monitoring, backups. These are listed apart, and count for more only when an attacker can set them off. A question about a page or feature that was never built is never more either.
- A money rule that can be bent only a little each time, and only by somebody who is buying anyway, such as a promotion used twice. The amount counts, also when nothing limits it.
- Something the app does on purpose, such as links that are public by design. Only what goes beyond the purpose is rated.

**What every High and Critical has to say.** Who the attacker is, what they need beforehand, and what they get today that they should not have. When neither the reviewer nor the second look can say it, the finding is Medium. The second look asks all of this of VSG's own findings too.

### What may hold a release back

How bad something is and whether it may stop your release are two questions. A security problem may stop it only when the second look has not shown, with lines of your code, that one of these four is missing:

1. **It can be done today**, with the rights, settings and code that exist. This asks only whether somebody can make it happen, not how bad it is.
2. **Every step is in that person's own hands**, or is something others do in ordinary use. When somebody else has to choose to help, such as staff who promote the wrong person, it is not.
3. **They get more than they were entitled to.** A former member who still opens what they could have copied gets nothing new. New private material after they left is new.
4. **The harm is serious**, the first time or because it adds up. Serious harm to one person counts. When it is not clear how far the harm goes, the realistic worst counts. The second look has to say how much that is, and what keeps it there. Harm is not serious when a limit or a price keeps it small, when the person could get or pass on the same thing in a rightful way, or when you can switch it off and little is lost until then. This never counts for a mistake that is wrong in every app, for harm that reaches everybody, or for taking over accounts or running code.

Each is answered yes, no, or "cannot be told from the project". Only a no with lines of code lowers a finding: it is then Medium at most and holds nothing back. What the project does not show never lowers anything by itself. It is judged as such a set-up normally is, for example: a key that is public by design is in a stranger's hands, and a server can reach other hosts. The entry then says what was assumed, and what you can check to clear it.

Some mistakes are wrong in every app, such as a server that fetches any address it is given, private files in an open store, or a payment message that is accepted without its signature. VSG never asks you whether those are meant to be so.

 `report-details.md` shows the four answers and the rating the reviewer first gave. When the second look gave no answers, that is unfinished work and the result is `INCOMPLETE`; a Critical without answers still blocks.

**Problems nobody attacks never hold the result.** VSG is a security gate. Money that is lost by itself, something that does not work and how the app is run keep their own rating, which can be High. The line under the result then says so, for example "3 serious problems need no attacker: 2 lose money, 1 does not work. They do not change the security verdict, but fix them before launch." When such an accident gives somebody access or information they should not have, it is a security problem and counts as one.

`report-details.md` shows the four facts of the rating under each finding, so you can see where a rating comes from. VSG cannot check that the facts are true. The second look checks them against the code.

## What a proof has to run

A test proves something about your app only when it runs your app. So VSG reads each test to see what it runs, and shows the difference:

| What the test runs | What the result says |
| --- | --- |
| Your app's own function or route | Observed in an isolated test of your code (some services simulated) |
| Your own SQL files, loaded into a real database that the test starts | Observed with a local database and your rules |
| A copy of your app that the test starts and sends requests to | Observed in a running local copy |
| Nothing: there is no test, or it did not show the problem | Reported from code |
| A copy of the part with the flaw that your assistant wrote | Reported from code. A test showed it only on a copy your assistant wrote, not on your app (or, for database rules, "on a copy of your rules, not on your database") |

The reviewers may prove anything they can prove with a short test, whatever its rating, and VSG runs every one of them again itself. The second look reads the test, and can say that it rewrites the thing it claims to test. A test of such a copy does not count as observed in your app. A copy that shows nothing also says nothing against it.

A flaw that lives only in your database rules cannot be shown without a database. When your project has no database engine a test can start (VSG looks for `@electric-sql/pglite` and `embedded-postgres` in `node_modules`), VSG does not ask for a test.

Every problem that holds the release back and that no test shows says why there is no test, and how to see it by hand: the request or query to run, and what a safe answer looks like. `vsg proof` prints the same.

What a test showed does not change how sure your assistant said it was. The report gives both, and what is still uncertain.

A test can also decide nothing. It first tries the honest request, and when that fails it cannot say anything about the dishonest one. That is "inconclusive", and so is a test that was stopped half-way or reported both outcomes. It counts for nothing and against nothing.

### Which test runner

A test needs something to start it. VSG looks at what your project really has:

- **Package manager:** npm, pnpm, yarn or bun, from the `packageManager` line in `package.json` or from your lockfile.
- **Test runner:** Vitest or Jest when it is installed, in your project, in one of its packages (such as `apps/web`) or in a folder above it in the same repository. Bun's own runner when your project uses Bun and has neither. Plain Node always works as well, with `tsx` when you have it. Other runners, such as Mocha or Playwright, are not used.

Your assistant may start that runner in the usual ways, for example `pnpm exec vitest run`, and only on files in the proof folder. It may not start your package scripts, because a script can do anything. VSG starts the same runner itself, set to run once and stop.

When the packages of your app are not installed, most tests cannot run. The review still reads the code. VSG says so at the start and in the result, with the one command that repairs it, such as `pnpm install`. VSG installs nothing itself.

## When two reviewers agree

With `--thorough`, the two reviewers do not know of each other. When both report the same problem, that is evidence of its own. The result says "Two reviewers found this independently." A serious problem of that kind needs no second look to block. If the second look still says it is wrong, it stays on the list and the result is `INCOMPLETE`: two say yes and one says no, so you decide.

What only one reviewer reported gets the second look like everything else.

## The second look, and what it can change

The second look is still your assistant's opinion, so VSG limits what it can do.

- A finding that a test of your app showed cannot be set aside. Its rating can still be corrected, up or down, because a test shows that something happens and not how bad it is.
- For every Critical and High it answers [four questions](#what-may-hold-a-release-back), also when the reviewer has answered them. It can raise a finding to High only when none of the four is a no.
- It corrects a rating by correcting the facts. VSG works out the new rating. A lower one needs lines of code.
- When it finds that a test runs a copy and not your app, the finding counts as shown on a copy only.
- A critical finding loses one step at most, to High, unless cited code shows that one of the four facts is missing. Then it is Medium.
- When the suggested repair would break something people rightly do, or open another hole, it gives a better one. `report-details.md` says why.
- Any other finding that is shown to be wrong, with lines of code to back it, leaves the list of problems. The report keeps it under "Set aside, with the reason". The place it was about is then marked **disputed**, not protected: one reading says there is a problem and another says there is none. Read those yourself.
- Something VSG's own checks could not decide can be answered too. It then moves to "Set aside", with the reason. That is your assistant's word, not VSG's. It never turns a result into a pass, because these items never stopped a pass.
- What VSG's own checks decided from the code is judged as well, because a fixed rule cannot know your app. The reviewer has to answer each must-fix: it is real, it is rated too high, it is no problem, or it is open to everybody on purpose. The second look answers each again.
  - It is **set aside** only when both say so, with lines of code. It then no longer blocks. The result and the report list it under "Set aside, with the reason". Read those, because only you know what you meant. No repair is printed for it.
  - Its rating comes **down** when the second look shows with lines of code that the facts are too high. `report-details.md` shows both ratings and the reason.
  - Its **repair** is replaced when the assistant has a better one, for example because VSG's would break the feature.
  - When the reviewer has an entry about the same flaw, that entry's judged rating and repair count.
  - When nobody answered, it keeps its rating and says "Not reviewed by the assistant".
  - Keys that VSG found, holes in packages and what VSG saw on a live site cannot be set aside or lowered this way.

## The two reports

`report.md` is what you read. The first line is the security result. Under it stands how many serious problems need no attacker. Then:

| Section | What is in it |
| --- | --- |
| Must fix before release | Only what holds the release back, each entry whole: where, who, what it takes, what is lost, the repair in steps, and how it is known. The word **Fix** is used only here |
| Serious, and nobody has shown it yet | **Verify**: these keep the result from being a pass until you prove, repair or accept them |
| Serious, though nobody attacks | Money that is lost and things that do not work, in short form |
| Worth fixing | The Medium ones, one line each: what a stranger can do, what a signed-in person can do, money, things that do not work, hardening and housekeeping. The worst come first in each |
| Questions for you | **Decide**: only you know whether these are meant to be so |
| Low | The titles of the ones about security. The others are counted |

Then come packages to update, what was set aside, and what the result does not cover. A section with nothing in it is left out. A package with known holes is one entry of one line. VSG looks them up itself, so what your assistant remembers about old versions is not an entry. Things VSG could not decide are under what the result does not cover, not among the problems.

`report-details.md` lies beside it, to look things up in. It has the full text of every finding, every place, every reason, the command that shows each flaw, and a repair brief for each must-fix that you can copy into your assistant. `findings.json` has all of it for programs.

## What the result means

| Result | Meaning |
| --- | --- |
| `BLOCKED` | There is at least one problem you should fix before you launch. |
| `INCOMPLETE` | Something was not checked, for example an item the review skipped or a problem your assistant reported in a way VSG could not use. Or a finding waits for your decision. This is not a pass. The report says what is missing. |
| `PASS` | Nothing blocking was found by the checks and review that ran. It does not mean your app is secure. |

A `vsg review` result says what your assistant read, for example: `Your assistant read all 31 entry points and tables VSG lists. At first 4 were left out, and VSG sent them back.` VSG takes this from the assistant's own log of what was on its screen, not from what it says. An entry point (a route, an action, a database rule, a webhook, a job) counts as read when the lines that handle the request were on its screen, whether it used its file tool, a command such as `cat`, or a helper. A line that only turned up in a search does not count: the result says how many were only searched. When the log does not settle it, the result says that VSG could not tell, and a fresh start reads that code. That is a fact, and it is all it says: read is not the same as understood. With Codex, the log may not show which lines were read. Then the result says "Your assistant says it read".

A Deep `PASS` means: VSG's own checks found nothing you must fix, your assistant read everything on the list, the lines cited exist and hold code, and no serious problem was left open. It does **not** mean that your app is protected everywhere. A reviewer can read a line and miss what is wrong with it.

### Money and things that do not work

A bug can cost you or a customer money without anybody attacking: a promised rate that ends too early, a replaced invoice that can still be paid, a button that says "sent" when nothing was sent. `report-details.md` groups these under "Money and things that do not work". They never hold the result, and a serious one is named in the line right under it.

### What blocks, what waits and what asks you

VSG keeps these apart for every problem your assistant reports: how bad it is, how sure your assistant was, what a test showed, what the second look said, and whose rule it breaks. This table decides. The first row that fits counts, and nothing else does. No sentence shown to you is ever read back to decide a result.

| Row | When | What happens |
| --- | --- | --- |
| `intended` | You recorded that the app is meant to work this way | `close` |
| `no-attacker` | Money, a fault or how the app is run, where nobody attacks and nobody gets what is not theirs | `list` |
| `cannot-hold` | The second look showed with lines of code that one of the four facts is missing | `list` |
| `not-looked-at` | High, and the second look has not answered the four questions. The gap counts as unfinished work | `list` |
| `owner-decides` | High or Critical, and it rests on a guess about your business in particular, or the assistant asks whether it is meant to be so. Never for a mistake that is wrong in every app | `ask` |
| `observed` | High or Critical, and a test of your app showed it | `block` |
| `critical-test-disagrees` | Critical, and its test did not show it. Marked "needs confirmation" | `block` |
| `critical-reported` | Critical, and no test decided it. Marked "needs confirmation" | `block` |
| `high-upheld` | High with the four facts, upheld by the second look, your assistant was at least fairly sure, and no test of your app disagrees | `block` |
| `high-agreed` | High with the four facts, found by two reviewers who did not know of each other, not refuted by the second look, your assistant was at least fairly sure, and no test of your app disagrees | `block` |
| `high-reported` | Any other High | `hold` |
| `listed` | Medium and low | `list` |

`block` means you must fix it. `hold` gives `INCOMPLETE`: prove it, fix it, or have the owner accept it. `ask` gives `INCOMPLETE` until you answer. `close` takes it off the list with a visible note. `list` reports it and changes nothing.

**Why a High can block without a test.** Whether a test exists often says more about how easy the test was to write than about the flaw. A hole in a database rule is as real as one in a route, but hard to show on your computer. If only tested problems counted, the best assistant would be punished for refusing to write a fake test. So a High blocks when two separate starts of the assistant read the code and agree, with stated facts and cited lines. This is still your assistant's judgment. When you know it is wrong, the owner can accept it with a reason. A test of your app that ran and did not show the problem takes a High out of this rule.

**Why proof still counts.** It orders the list within each rating: first what a test showed, then what VSG found itself, then what a copy showed, then what was read in the code.

Sometimes the assistant reports a problem, writes a test (a small program that tries to do the bad thing), and the test does not show it. The problem keeps its rating and is listed under "Reported from code, test did not show it". The code may be fine, or the test may be wrong, so check those by hand.

## "What your assistant read" and "Judged by your assistant"

After `vsg review` the report lists every entry point and table with what is known about it: a problem was found there, or it was read and nothing was reported. It also lists what the reviewers took back after looking again, and what they say they could not judge.

When the review was done by hand there is no log, so every item needs an answer. For each item your assistant may answer "protected" (the code stops the wrong people). For a question about the whole app whose problems are listed on particular routes or tables, it answers "has findings" and names them. For a question about the whole app, such as payments, it may answer "not applicable" (there is nothing to protect). VSG cannot tell whether that is right. The report has a section that counts these answers and lists each one with the assistant's reason. Read it, above all for the parts of your app that handle money or other people's data.

Some database tables and storage buckets are only named in your code. The rules for who may read them live in your database or hosting dashboard (the website where you manage the service), which VSG cannot see. The report lists them under "Could not be checked from the code". A PASS says nothing about them, so check each one in the dashboard.

## "Reported from code, no test"

Your assistant described a problem and VSG checked that the code it points to exists, but no test showed the problem happening. It may be real. It may be a mistake. High and critical ones are listed separately so a pass does not hide them. Read them before you ship, and either fix them or ask your assistant to prove them.

A problem marked "Observed in ..." means VSG ran a command your assistant wrote and it printed the proof line. VSG cannot tell whether the test was a fair one.

## When the review file is not accepted

If your assistant wrote something VSG cannot accept (a wrong citation, a missing item), `vsg report` says so first, with the number of problems, and says each cause once. Give that list to your assistant, let it correct the file, and run `vsg report` again.

Such a review is never a pass, also when VSG could use none of the problems it reported. "The review found nothing" and "VSG could not use what the review found" are different answers, and the result says which one it is.

## "Suggestions from your assistant, not findings"

If somebody can do or get something they should not, it is a finding, whatever its size. A suggestion is advice with no such claim, such as a missing security header. Suggestions are listed apart. They are not counted or rated, they never change the result, and VSG does not check them.

They come only from a review done by hand. `vsg review` does not ask for advice. Everything a reviewer believes is wrong is a problem with a rating, or it says in words why it is not one, and the report lists those words.

## Known holes in packages

VSG knows that a package version has a published hole and that your app loads the package. It does not know whether your app uses the broken part. In `vsg review` your assistant answers that, with lines of code:

- **Yes.** A High hole then has to be fixed before you launch.
- **No.** The result says "Not reachable as used", with the reason. It unblocks nothing: a Critical hole still blocks, because this is only your assistant's word against a published hole.
- **Cannot tell.** Nothing changes. The same goes when this part fails.

## Accepting a risk is for the owner

A coding assistant must never create or edit `vsg.accept.json`. Only the owner of the project does. VSG records the name given in `approvedBy` and cannot confirm that a person wrote it. As a courtesy guard, VSG ignores an entry whose `approvedBy` is missing or is, as a whole, the name of a tool or a placeholder (such as `assistant`, `Claude Code`, `dependabot`, `me` or `owner`; a fuller name that only contains one of these, such as `Claude Monet`, is accepted). It also ignores one or whose `reason` is under 15 characters, and a PASS that rests on accepted must-fix findings says so in its first line.

Adding or changing a record in `vsg.accept.json` between two runs does not spoil the retest of other findings. An earlier must-fix finding that a valid record now covers reads "accepted by" or "checked by hand by" the approver, never "Fixed", and no longer keeps the run from passing. A record ignored under the approver and reason rules covers nothing.

## Limits

The last lines of every result say what was not reviewed in that run: your live site, your git history (apart from the search for keys), settings at your providers that are not in the code, routes VSG cannot list, and what the optional checks look for. When your app is larger than a limit, the result says which one and how much was left out: 2,000 things to review, 600 of them named to a reviewer, 20 serious problems sent for a missing test, and 40 tests run. It says when a reviewer ran out of time. It also says how often VSG could not find the exact lines of a route and accepted any line of its file. `findings.json` holds the same under `limits`.

VSG can check that:

- the code your assistant points to exists and has not changed;
- every item on the list was read, or has an answer when the review was done by hand;
- an observed problem was reported by a test run;
- your VSG settings files did not change during the review.

VSG cannot check that:

- your assistant's judgment is right, or that a note saying "this is protected" is true;
- a test is honest;
- nobody edited VSG's output files;
- you wrote the answers in `vsg.rules.json` yourself. VSG stops its own parts from writing there and notices a change during a review, but it reads what is in the file when a review starts. Look at it now and then: `vsg rules` prints it.

An assistant can miss things, and one that set out to deceive could.

The list of items is also not everything in your app. What is listed one by one: Next.js routes, Express routes (with their mount prefixes and middleware), server actions, `getServerSideProps` pages and middleware (code that runs before a request is handled); SvelteKit, Nuxt, Astro and Remix handlers; Supabase Edge Functions (small server programs Supabase hosts); database functions that can be called over the internet; tables, views and storage buckets named in SQL, `config.toml`, Prisma or Drizzle schema files, or the code. Other handlers registered in code (Hono, Fastify, Koa, NestJS, Python web frameworks), tRPC, GraphQL, Workers, Convex, Firebase rules and background jobs get one item per kind that names the files, so your assistant has to open them. VSG checks that it pointed to lines in the files (for handlers registered in code, in each file, up to 40), not that it looked at every handler inside.

Not listed: other pages and server components that load data, database triggers, servers written in other languages such as Go or Ruby, mobile and desktop screens, database libraries other than Prisma and Drizzle, and anything you set up by hand in a hosting or database dashboard. The assistant is asked to look at these too. For apps that handle money or sensitive data, a review by a security professional is still worth it. The exact rules are in [review-contract.md](review-contract.md).

## Fixing and testing again

1. Ask your assistant to fix the problems.
2. Run `vsg review --compare .vsg`. Answers about code that did not change are kept, and VSG says how many. Your assistant is asked only about the rest.

By hand: run `vsg deep --compare .vsg`, ask your assistant to follow the new brief (the kept answers are already in the review file), then run `vsg report`.

An answer is kept only when nothing changed in the file its route is in, in the files it points to, and in the project files those import. An answer about a table is asked again when any SQL file changed, and one about the whole app when anything changed. A new file can still make a kept answer wrong in ways VSG does not see, so run a full `vsg review` without `--compare` before a launch.

**"Fixed" needs a change VSG can see.** The code behind the problem has to be different: its own file, the lines it pointed to, or a file those import. When the test gives another answer and the code is the same, VSG says: "The result changed without a recorded repair. VSG cannot say it is fixed." A change to `package.json` or a lock file alone does not count as a repair here.

VSG marks each earlier problem as fixed, still present or cannot verify, and marks new ones as new. It does not call something fixed just because it was not looked for. A problem your assistant found counts as fixed only when the code behind it changed and the test that showed it in the earlier run is run again, unchanged, and no longer shows the problem. A new answer of "protected" never does it. If no test had shown the earlier problem, or the test or a test helper it uses was changed or removed, it reads "cannot verify": check it by hand, and the owner can then record it in `vsg.accept.json`. The assistant also cannot lower an earlier rating.
