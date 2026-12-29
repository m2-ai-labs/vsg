<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/vsg-lockup-dark.svg">
    <img src="assets/brand/vsg-lockup.svg" alt="VSG logo" width="320">
  </picture>
</p>

# VSG (Vibe Security Gate)

VSG is a security checker for apps and websites built with AI coding tools. It is for people who are not security experts: it reads your project, explains the problems it finds in plain words and tells you how to fix them.

This is version `2.0.0-alpha.2`, an early (alpha) version. It is on npm (the public package store) under the tag `next`, so include `@next` when you get it from there.

## Try it

You need [Node.js](https://nodejs.org/) 22.13 or newer. Node.js is the program that runs VSG.

Run this in your app's folder:

```
npx -y @m2-ai/vsg@next review
```

The `-y` lets npx fetch VSG without stopping to ask.

This is the main way to use VSG. It runs VSG's own checks, then starts the coding assistant you already have (the Claude Code command line, installed and signed in; Codex is also supported but not yet tried with a real Codex, and it can read your `.env` and key files) to review your app the way a security consultant would, proves what it can with small tests, and ends with a short list of what to fix first. For a middle-sized app it takes 20 to 30 minutes, and it uses your own assistant's plan or credit. VSG starts it with limits: it reads and searches your project, it may write only proof tests, in one folder, `test/vsg-proofs/` (or the same folder inside your app's test folder), and it gets no web access and no connected tools. Claude Code may run only your test runner, on those tests. Codex may run commands inside its own sandbox, which has no network. [The exact list is here](docs/review.md#exactly-what-your-assistant-may-do). A proof test is a program that runs on your computer with your rights, so **do not run this on code you do not trust**. Without one of those assistants, VSG prints how to do the review by hand with yours.

For a check in seconds, with no assistant:

```
npx -y @m2-ai/vsg@next scan
```

To keep it in your project instead:

```
npm install --save-dev @m2-ai/vsg@next
npx vsg review
```

Or run it from a copy of this repository:

```
npm ci
node bin/vsg.mjs review <your app folder>
```

To see it on a made-up app first, run `node scripts/demo.mjs`.

A check ends with one of three results. The number is the exit code, which scripts and build servers read.

| Result | Exit code | What it means |
| --- | --- | --- |
| `PASS` | 0 | The checks that ran found nothing you must fix. It does not mean your app is secure. |
| `BLOCKED` | 1 | There is at least one problem to fix before you launch. |
| `INCOMPLETE` | 2 | Something could not be checked, so VSG does not say pass. The output says what. |

Exit code 3 means the command could not start, for example because the folder does not exist.

A Deep `PASS` rests partly on your coding assistant. The first line says how many answers it gave that VSG did not check, such as "this route is protected". VSG checks that the cited lines exist and hold code, not that they protect anything. A high or critical problem that was reported but not proven gives `INCOMPLETE`, not `PASS`. So does one that depends on how you want your app to work, until you answer. When the owner accepts a finding, VSG records the name given and cannot confirm that a person wrote it.

## What you see

Part of the output for the sample app in this repository (`...` marks lines cut here):

```
$ node bin/vsg.mjs scan examples/sample-saas/vulnerable --offline
...
BLOCKED: 4 must-fix findings
Offline: known holes in your packages were not looked up.
Level: Quick
Findings: 4 to fix, 0 could not be verified, 2 other. Ratings: 1 critical, 4 high, 1 low.
What to do first:
...
  Must fix 3 of 4: high: Table public.invoices has row level security disabled (supabase/migrations/20260101000000_initial_schema.sql:22)
    How to fix: alter table public.invoices enable row level security; -- Then add ... (more in the report)
...
```

Row level security is the database rule that decides who may see or change each row. `--offline` tells VSG not to use the network.

The report is `report.md`, in the `.vsg` folder inside your project. The full text of every finding is in `report-details.md` beside it. This is part of one finding there:

```
2. **High**: Anyone can fake a payment: this Stripe webhook never checks the signature (VSG-1a16a918)
   - What: This handler acts on Stripe events, but neither it nor the functions it calls verify the stripe-signature header.
   - Where: app/api/webhooks/stripe/route.ts:5
   - Why it matters: A webhook URL is public. If events are not checked, anyone can post a fake "payment succeeded" message and unlock paid features without paying.
   ...
```

A webhook is an address that another service, here Stripe, calls to tell your app something happened. Each must-fix finding also says how to fix it and how to confirm the fix, with a text you can paste into your coding assistant.

After a `vsg review`, `vsg proof` in your project folder runs its small tests again and says whether each flaw still shows.

To check your fixes, run the same command again with `--compare <folder of the earlier results>`. VSG marks each earlier problem as fixed, still present or cannot verify.

## Three levels

The commands below are written as `vsg`. With npx, type `npx -y @m2-ai/vsg@next` instead. From a copy of this repository, type `node bin/vsg.mjs`.

| Level | What you run | What you need |
| --- | --- | --- |
| Quick | `vsg scan` | Nothing to set up. Usually takes seconds. |
| Deep | `vsg review` (or by hand: `vsg deep`, then your assistant reviews, then `vsg report`) | A coding assistant that can read your files and run commands. |
| Launch | `vsg release --url <address>` | The Deep review, plus a running copy of your site. |

**Deep.** `vsg review` does the whole expert review in one command. It starts the Claude Code command line you already have (or Codex, not yet tried with a real Codex), asks you a few short questions about your app's rules (what is paid, who may see what), and has it review the whole app in one conversation: a full review, a second look for what it missed, and fixed questions about your sign-in, data, money and messages. Bugs that cost money and things that do not work are listed too. VSG names what it has not read and checks that every problem on its list arrives. It proves what it can with small tests, VSG runs each test itself, and a fresh start of the assistant tries to show that the serious findings are wrong and that the repairs do no harm. Expect half an hour to an hour for a middle-sized app, on your assistant's own plan or credit; the result says how long it took and what the assistant says it cost. `--thorough` starts two independent reviewers and uses about twice as much. Your answers are kept in `vsg.rules.json`, and `vsg rules` lets you change them. `--no-questions` skips the questions. [The expert review](docs/review.md) lists exactly what your assistant is allowed to do. With another assistant, do it by hand: `vsg deep` writes instructions for your coding assistant in `.vsg/agent/brief.md`. Ask it to "follow the brief in `.vsg/agent/brief.md`". It reviews who is allowed to do what in your app. Then `vsg report` checks the evidence it gave. See [the expert review](docs/review.md). There is also a ready-made [skill](skill/vibe-security-gate/SKILL.md), a file of instructions that some assistants can load.

**Launch.** `vsg release` starts a new Deep check and also sends read-only requests to your site, so have your assistant follow the new brief and then run `vsg report`. You first list your site's address, in `~/.vsg/targets.json` on your computer or under `urls` in `vsg.config.json`. Extra tests with `--active` try to see whether a visitor, or a second test account, can read data that is not theirs. They need some setting up, and for a site that is not on your own computer you first prove you own it with `vsg verify <address>`. See [checking your live site](docs/live.md).

## What it checks

Some checks run only when your project uses a certain tool. The full list, with what each one misses, is in [docs/coverage.md](docs/coverage.md).

| Topic | Quick check | `vsg deep` adds (`vsg release` adds these and the live site) | `--extended` adds |
| --- | --- | --- | --- |
| Passwords and secret keys | Private keys that reach the browser; known kinds of keys in your files; settings files with secrets that were ever saved to git (your saved versions) | Keys in your git history | More secret scanning, including build output |
| Sign-in and access | Next.js server code that changes data without checking who is asking; private pages a shared cache could show to others; bot checks the server ignores | Your assistant's review of who can do what; tests on your live site (release) | |
| Database and storage | Supabase tables and file storage open to visitors; input that can change a database query | A test of what a visitor can read from your live database (release) | |
| Payments | Fake Stripe messages being accepted; the browser deciding the price | Your assistant's review of the money logic | |
| Web pages and requests | Settings that let other websites act as your visitors; unsafe text shown as page code; unsafe reading of XML (a data format) | Live site settings, exposed files and email address records (release) | |
| Outside code you install | Packages with known security holes; install protection | | Signs of tampered packages; license warnings (Deep and Launch); a package list (Launch) |
| Coding assistant | Project files that could hijack your assistant or run commands | | Virus scan (Deep and Launch) |
| Build and hosting | Secrets in Cloudflare Workers settings | | Risky code patterns, server and GitHub settings, mobile and desktop app settings; your own tests (Deep and Launch) |

## What leaves your computer

VSG has no telemetry: it does not send us or anyone else a report of how you use it.

**A normal `vsg scan`** uses the network for one thing, the check for packages with known holes:

- It sends the names and exact versions of packages that come from public registries (package stores) to `api.osv.dev`, a public list of security holes, and then asks it about the holes it named.
- If something is found, it downloads a list of holes under attack from `www.cisa.gov`.
- It does not send your code, your file paths or the names of packages it can tell are private. With pnpm, bun or newer Yarn, a private registry set only in your home folder cannot be told apart from the public one.
- `--offline` (or the setting `VSG_OFFLINE=1`) makes no request. The result says this check was skipped, and can still be `PASS`.

VSG writes its results to `.vsg` in your project, or to the folder you give with `--out`. It also keeps the public answers for 24 hours in `.vsg/cache` in your home folder. A Quick check never runs your project's code.

**Deep:** your coding assistant reads your code, and most assistants send what they read to their AI company. `vsg report` and `vsg review` run the test commands your assistant wrote, on your computer. With `vsg report` you can read them first. Do not use `vsg review` on code you do not trust.

**Live checks** ask the site you name for its home page, its scripts and a short list of files that should not be public, such as `/.env`, and look up its domain name records. A firewall may notice and block you for a while. They only read, at most 2 requests a second and 500 in a run. With `--active` they also send the sign-ins you copied from your two test accounts, to your site only, and ask your Supabase project, using its public key, how many rows a visitor can see. `vsg verify <address>` without `--check` sends nothing.

**`--extended`** (see below) sends more:

- Package names and versions to public package and security services.
- At Deep and Launch level, each secret key it finds to the company that issued it, to ask if the key still works. `--no-validate` stops this.
- Requests to GitHub or Supabase, if you have set an access token for them.
- It can run your project's own build and test commands, which may send whatever they normally send.

The extra tools are other people's programs, and so is your antivirus. VSG cannot promise what they send.

## What it does not do

- Its checks read your code. They can miss problems and can raise false alarms.
- Most Quick code checks read only JavaScript and TypeScript, and several only Next.js.
- In the Deep level your assistant does the judging. VSG checks what it read and that the evidence exists, not that the judgment is right.
- It does not see most settings in your hosting, database, cloud or payment dashboards.
- It does not check that there are limits on password guessing, sign-ups or paid AI calls.
- It does not replace a test by a security professional, above all for apps that handle money or sensitive data.

Read [what VSG does not check](docs/coverage.md#what-vsg-does-not-check) before you rely on a `PASS`.

## Extra tools (optional)

```
vsg setup
vsg scan --extended
```

`vsg setup` downloads outside scanning tools and checks each download against a fixed fingerprint. `vsg doctor` shows what is ready. It is large: about 250 MB of tools and about 4 GB of Docker images (sealed boxes that some checks run in), most of it for the mobile app check. To fetch only some tools, name them: `vsg setup osv-scanner betterleaks`.

The tools are set up for Windows and Linux on Intel or AMD processors. On a Mac, most of them cannot run. Some need Docker (a program that runs other programs in a sealed box): on Windows that includes the code pattern and virus scans. On Linux, you install the ClamAV antivirus yourself for the virus scan.

## Help, contributing and license

- Questions and ideas: [GitHub Discussions](https://github.com/m2-ai-labs/vsg/discussions). The project is at [github.com/m2-ai-labs/vsg](https://github.com/m2-ai-labs/vsg).
- False alarms, missed problems and new checks: [CONTRIBUTING.md](CONTRIBUTING.md).
- A security problem in VSG itself: report it privately, as [SECURITY.md](SECURITY.md) says.
- License: Apache-2.0, see [LICENSE](LICENSE). The sample app under `examples/` is made up. Never put its `vulnerable` version online.

The open-source tool is complete on its own, and a hosted service is planned.
