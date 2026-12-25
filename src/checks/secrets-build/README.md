# secrets-build

Looks for secret keys inside the files your build produces, which is what you actually ship.

## What it finds

- What Betterleaks, an outside secret scanner, reports in `.next`, `dist`, `build` and `out` folders. VSG reports what it reports.

## When it runs

Only with `--extended`, at Deep and Launch level, when such a folder exists. Needs Betterleaks (`vsg setup`). It asks the key's provider over the network whether a found key still works, unless you pass `--no-validate`.

## What leaves your computer

Without `--offline`, the found key itself is sent to the provider that issued it, to ask whether it still works. `--no-validate` stops that. With `--offline` nothing is asked and the result says so. Whether Betterleaks sends anything else cannot be told from what this project records about the tool.

## Limits

- It does not build your app. Old build output is scanned as it is.
- Other output folders, and folders more than a few levels down, are not found.
- Keys of unknown shapes, or keys split into pieces or encoded, can be missed.
- Framework cache folders are skipped, and files over 10 MB are not scanned.
