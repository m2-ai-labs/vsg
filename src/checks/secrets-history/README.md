# secrets-history

Looks for secret keys in your git history, including ones you have since deleted from the code.

## What it finds

- What Betterleaks, an outside secret scanner, reports in past commits (saved versions). VSG reports what it reports, once per key.

## When it runs

Only with `--extended`, at Deep and Launch level, in a git project with at least one commit. Needs Betterleaks (`vsg setup`) and the full history. It asks the key's provider over the network whether a found key still works, unless you pass `--no-validate`.

## What leaves your computer

Without `--offline`, the found key itself is sent to the provider that issued it, to ask whether it still works. `--no-validate` stops that. With `--offline` nothing is asked and the result says so. Whether Betterleaks sends anything else cannot be told from what this project records about the tool.

## Limits

- It does not run on a partial copy of the history (a "shallow clone").
- Keys of unknown shapes, or keys split into pieces or encoded, can be missed.
- Copies of your code elsewhere, such as forks, logs and chat messages, are not searched.
- A key that is also still in the current files is reported by `secrets-tree` instead.
- A weak match in a file that no longer exists does not block.
- Files over 10 MB are not scanned.
