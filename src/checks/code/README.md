# code

Looks for insecure patterns in your code, such as user input reaching a database query or a system command.

## What it finds

- Matches from Opengrep, an outside code-scanning tool, using a fixed set of security rules from the `semgrep-rules` project.
- Matches from VSG's own rules in `rules/`, for example a Stripe webhook with no signature check or an AI key used in browser code.
- VSG reports what Opengrep reports. It removes duplicates and a few cases where it can see a sign-in check in front of a write.

## When it runs

Only with `--extended`, at Quick level and up, when there are JavaScript, TypeScript, Python or Docker files. Needs Opengrep and the rules (`vsg setup`). On Windows it also needs Docker (a tool that runs programs in a sealed box).

## What leaves your computer

Nothing from your project. On Linux and macOS, Opengrep runs directly with its version check switched off; whether it sends anything else cannot be told from what this project records about the tool. On Windows it runs in a container with no network.

## Limits

- Only JavaScript, TypeScript, Python and Dockerfiles, and only the rule folders VSG selects. Go, Ruby, PHP, Java and other languages are not checked.
- A rule matches a pattern. It does not understand what your app is meant to allow.
- Files Opengrep cannot parse are listed in the report and may be only partly checked.
- `node_modules`, `.next`, `dist`, `build`, virtual environments and `fixtures` folders are skipped.
- Very large files are skipped by Opengrep.
