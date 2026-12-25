# Security policy

This page is about security problems in VSG itself. If VSG found a problem in your app, follow the fix in your report.

## How to report

Report it privately. Do not open a public issue or discussion.

1. In this repository, open the **Security** tab and choose **Report a vulnerability** (`https://github.com/m2-ai-labs/vsg/security/advisories/new`).
2. If you cannot use that, write to `security@m2ai.tech`.

Please include the VSG version or commit, your operating system, the command you ran, what happened, and the smallest example that shows it. Use made-up values. Never send a real key, password or customer data.

Please do not test against sites or accounts that are not yours.

## What to expect

| Step | When |
| --- | --- |
| We confirm we got your report | Within 5 working days |
| We tell you whether we can reproduce it and how serious we think it is | Within 14 days |
| We fix it | As soon as we can. Serious problems come first |

We ask you to keep the details private until a fix is released, or for 90 days, whichever comes first. We will credit you if you want. There is no paid bug bounty.

## What is in scope

Report these privately:

- **A wrong pass.** A way to make VSG say `PASS`, or call a problem "fixed", for something it says it checks. This includes a file in a project that hides findings or turns checks off without VSG saying so.
- **Running project code.** A way to make a default scan, or reading a project's files, run code from that project.
- **A leaked secret.** A secret value showing up in VSG's terminal output, report or other output files, or being sent anywhere other than the documented cases: asking the company that issued a key whether it still works (only with `--extended`, and `--no-validate` stops it), and the sign-in values and public key that a live test sends to your own site and database.
- **Getting past the live-test limits.** A way to make VSG send requests that [docs/live-contract.md](docs/live-contract.md) forbids, for example to a host it should not contact or with a method other than GET or HEAD.
- **Writing or reading where it should not** because of something in the project: writing anywhere but the output folder and VSG's own folders (`.vsg` in your home folder and the tools cache), or reading outside the project.
- **A tampered download** being accepted by `vsg setup`.

If you are not sure, report it privately.

## What is a normal bug

Open a public issue for these:

- VSG missed a problem it does not claim to find, or that its limits list. Use "Missed vulnerability".
- VSG warned about safe code. Use "False positive".
- A crash, a confusing message or a wrong line number.
- A weakness in a package or downloaded tool that VSG does not expose. Report it to that project.

These work as designed:

- `vsg report` runs the test commands your coding assistant wrote. See [docs/review.md](docs/review.md).
- The optional `--extended` checks at the Deep and Launch levels can run your project's own build and test scripts. The output says so.
- Settings in `vsg.config.json` and `vsg.accept.json` can change the result. VSG shows that they are in use.
- Someone who can already set environment variables or edit VSG's own files can change what VSG does.

## Supported versions

VSG is in early development. Only the newest version on the main branch, and the newest published release, get security fixes.

| Version | Supported |
| --- | --- |
| Newest `2.x` release | Yes |
| Older releases | No |
