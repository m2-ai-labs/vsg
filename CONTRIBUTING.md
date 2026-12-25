# Contributing to VSG

Thank you for helping. VSG is for people who build web apps with AI coding tools and are not security specialists. A good change makes their result more correct or easier to understand.

The tool and every check are free and open under Apache-2.0. A paid hosted workspace (saved reports, monitoring, agency features) will come later as a separate private product. Nothing in this repository depends on it, and no check will ever be held back for payment.

By taking part you agree to follow the [code of conduct](CODE_OF_CONDUCT.md). To report a security problem in VSG itself, do not open an issue. Read [SECURITY.md](SECURITY.md).

## Set up

You need Node.js 22.13 or newer, and git.

```
git clone https://github.com/m2-ai-labs/vsg
cd vsg
npm ci
npm test
```

There is no build step. The code is plain ES modules (`.mjs`).

Tests that need extra downloaded tools are skipped when you do not have them. If you have run `vsg setup` and Docker is not running, two tests fail and say so. Some tests measure speed and can fail on a busy computer. Run those again on their own.

## The default tool needs only Node

A plain `vsg scan` must work with Node and nothing else.

- `@babel/parser` is the one package VSG depends on. Do not add another without agreeing it in an issue first.
- A default check never downloads a tool, never starts another program (except asking git read-only questions, such as which files are tracked) and never runs the code it reads.
- A check that needs a downloaded tool or a token, or runs project code, is optional. It sets `extended = true` and only runs with `--extended`.

## Ways to help

- Report a false alarm. These matter most, because they teach people to ignore the tool.
- Report something VSG missed.
- Improve the wording of a finding so it is easier to act on.
- Add a check.

Use the issue forms. Never paste a real key, password or customer data into an issue or a test. Do not post code you are not allowed to share. A few lines that you wrote to show the problem are best.

## Add a check

The full walkthrough, with a working example, is [docs/writing-a-check.md](docs/writing-a-check.md). The rules are in [docs/check-contract.md](docs/check-contract.md). In short:

1. **Propose it.** Open a "New check proposal" issue. Say what goes wrong, who it hurts and what safe code looks like. Wait for a yes before a large piece of work.
2. **Write the spec** in `docs/checks/<id>.md`: what is vulnerable, what is safe, what is ambiguous, and the limits.
3. **Write fixtures** in `test/fixtures/checks/<id>/`: at least two vulnerable, two safe and two ambiguous small projects, and `expected.json`.
4. **Write the module** in `src/checks/<id>/index.mjs`, with a `README.md` next to it.
5. **Write tests** in `test/<id>.test.mjs` for what the fixtures do not cover.
6. **Run** `npm test`, then try the check on a real app of your own.

After adding a check or changing a check's README, run `npm run coverage` to rebuild [docs/coverage.md](docs/coverage.md). A new check also needs an entry in `scripts/coverage-data.mjs`.

## What makes a check acceptable

- **No false blocks on ordinary safe code.** Think about how people really write it, including what AI coding tools usually produce.
- **It says "could not verify" instead of guessing.** A guess in either direction is a bug.
- **Plain findings with an exact fix.** Say what is wrong, why it matters, how to fix it and how to confirm the fix. No unexplained jargon.
- **It never runs project code.** It only reads files, through the shared helpers.
- **No network, unless disclosed.** Today only `deps-advisories` uses it by default: it sends public package names and versions to the OSV database, and `--offline` turns it off. A new network use needs agreement first, and must be written down in the check's spec, the README and the output.
- **Same files, same result.**
- **It states its limits.**

## Original work only

Write your own code, rules and examples. Do not copy from another scanner, rule collection, training app or product, even if it is open source. If you believe something should be reused, ask in an issue first and name the source and its license.

You may use an AI coding tool. You are still responsible for what you send: read it, test it, and make sure you have the right to contribute it.

## Sign your commits (DCO)

VSG accepts contributions under the [Developer Certificate of Origin](https://developercertificate.org/). It is a short statement that you have the right to submit the work under the project's license. There is no contributor license agreement to sign.

Add `-s` every time you commit:

```
git commit -s -m "Short description of the change"
```

This adds a line like this to the commit message:

```
Signed-off-by: Your Name <you@example.com>
```

The line must use the same email address as the commit's author. Set yours with `git config user.name` and `git config user.email`. GitHub's private `noreply` address is fine.

Forgot it? For your last commit:

```
git commit --amend -s --no-edit
```

For every commit on your branch:

```
git rebase --signoff main
git push --force-with-lease
```

A check on each pull request looks for the line.

## Pull requests and review

- Keep each pull request to one thing.
- Fill in the checklist in the template.
- Tests run on Linux, macOS and Windows.
- A maintainer reads every change. For a check, they look at the spec first, then try to make it block safe code and miss vulnerable code. Expect requests for more safe cases.
- Fixtures and expected results are not weakened to make a test pass. If one is wrong, say why.
- Changes to the gate (`src/core/gate.mjs`), the contracts in `docs/`, the live-test rules and the workflows are decisions for the maintainers. Open an issue first.
- This is a small project. A reply can take a while. A polite nudge after two weeks is welcome.

## Out of scope

- Attacking sites or testing sites the user does not own. Active testing is limited by [docs/live-contract.md](docs/live-contract.md).
- Running or changing the user's project during a default scan.
- Sending source code, findings or usage data anywhere. The expert review is done by the user's own coding assistant, which has its own rules.
- Calling an AI model from inside VSG.
- Style, speed or code quality advice that is not about security.
- Features that only work with a paid service.
