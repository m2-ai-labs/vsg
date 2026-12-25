# secrets-tree

Looks for passwords and secret keys written in your project's files.

## What it finds

- What Betterleaks, an outside secret scanner, reports in your current files. VSG reports what it reports, without ever showing the full key.
- Weak, generic matches are warnings only.

## When it runs

Only with `--extended`, at Quick level and up, on any project. Needs Betterleaks (`vsg setup`). At Quick level it stays on your computer. At Deep and Launch level it asks the key's provider over the network whether a found key still works, unless you pass `--no-validate`.

## What leaves your computer

At Quick level, nothing. At Deep and Launch level: without `--offline`, the found key itself is sent to the provider that issued it, to ask whether it still works. `--no-validate` stops that. With `--offline` nothing is asked and the result says so. Whether Betterleaks sends anything else cannot be told from what this project records about the tool.

## Limits

- Files git ignores, such as most `.env` files, and `node_modules` are not scanned here.
- Keys of unknown shapes, or keys split into pieces or encoded, can be missed.
- Files over 10 MB, and very large minified files (code squeezed onto few lines), are not scanned.
- Common placeholder passwords and addresses of databases on your own computer are not reported.
- Keys saved in your hosting service's settings are not seen.
