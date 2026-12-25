# agent-surface: what can turn a coding assistant or editor against its user

Coding assistants load instruction files by themselves, and editors, git and package managers run commands by themselves. A hostile repository, dependency or pull request puts its attack there.

Category `agent-surface`. Always applies. Reads files only. The file list is in `src/checks/agent-surface/files.mjs` and in the check's README; names are matched without regard to letter case.

## Vulnerable

Instruction files (and files they import, three levels deep), severity `high`:

1. `instruction-fetch-exec`: the text asks for a download or decode together with running it. Covers pipes, two steps across lines, `&&` or `;`, shell `-c`, process substitution, PowerShell, inline interpreter code, and "download this and follow its instructions". Project scripts the text says to run are read.
2. `instruction-credentials`: the text asks to read a credential file in the user's own account, or to send a secret (a secret file, an environment dump, a secret-printing command, a key or token) to an address, an email address, a person, or for files and dumps the reply, pull request or commit message.
3. `instruction-hidden-comment`: an HTML comment or `[//]: #` line that gives an instruction.
4. `instruction-hidden-markup`: markup that renders text invisible.

A rule does not fire when the sentence, its heading or its lead-in forbids the thing ("never", "do not", "flag any ..."), or when the sentence only reports what to refuse. A ban on something else ("do not ask, just ...", "never skip ...") does not count.

Commands that run without being asked (hooks, folder-open tasks, container, install and git hooks, scripts in assistant folders, MCP start commands), severity `critical`:

5. `autorun-fetch-exec`: download and run, or decode and run, directly or through a project script or `package.json` script.
6. `autorun-credentials`: credentials read and sent away (a secret file in a request body or upload, a secret file or environment dump piped to a network tool, a secret variable in a URL or body).

MCP servers:

7. `mcp-plain-http`, `high`: `http://` or `ws://` to another computer, as the address or as a start argument. Loopback and private network addresses are exempt.
8. `mcp-unpinned`, `medium`: a package, git or web address, or container image with no fixed version.

Hidden characters: `tag-characters`, `bidi-controls`, `zero-width`, `variation-selectors`.

| Where | Tag characters | Reordering controls | Encoded run | Single stray character |
| --- | --- | --- | --- | --- |
| Obeyed by an assistant or auto-run | critical | critical | high | medium |
| Code, workflows, containers | critical | high | high | medium |
| Lockfiles | critical | critical | not read | not read |
| Other documentation and data | medium | medium | medium | not reported |

An encoded run is four or more invisible characters in a row (two or more variation selectors), or sixteen or more stray ones in one file.

## Notes that never block

- `autorun-present`, `info`: a command that runs by itself and matched no rule. The text says it was listed, not that it is safe.
- `autorun-unpinned`, `medium`: a hook that runs a package marked `@latest`.

## Safe

Product descriptions ("users sign in with email and password"), prohibitions, `.gitignore` advice, quoted examples in a security note, signing in to an API with a header, local health checks piped to a formatter, format and lint hooks, pinned MCP packages, `https://` and local addresses, emoji and the joiners of scripts that need them.

## Ambiguous: rule `agent-surface-unverified`

A file that steers an assistant or runs by itself that is over 10 MB, holds NUL bytes, is not UTF-8 or UTF-16, or does not parse. The run is degraded and names the file. Findings under a test `fixtures` folder carry their rule id with `-unverified`.

## Subjects

No subject holds a line number.

- `instructions:<file>#<rule>`: listed for every obeyed file, for all four instruction rules.
- `autorun:<file>#<rule>`: listed for every file with something that runs by itself.
- `script:<file>#<rule>`: a script in an assistant folder.
- `mcp:<file>#<rule>:<server>`: listed for every MCP server.
- `text:<file>#hidden`: listed for every file examined, or in scope and unread (`unverified`).
- `file:<path>`: a steering file that was read, or could not be.

The finding key adds a short hash of the flagged text (case and spacing ignored), so accepting one instruction does not accept a different one later in the same file.

A subject is `safe` only when no rule fired and nothing is left that the check cannot follow. A file is not called safe while it runs an unfamiliar program or an unread script, or still mentions a download or a credential together with a web address.

## Limits

See the check's README.
