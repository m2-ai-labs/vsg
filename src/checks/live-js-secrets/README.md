# live-js-secrets

Looks for secret keys inside the JavaScript your running site sends to every visitor.

## What it finds

- What Betterleaks, an outside secret scanner, reports in your page and its scripts. VSG reports what it reports.
- A Supabase `service_role` key (a key that can read and change your whole database).

## When it runs

Only with `--extended`, with `vsg url` or `vsg release --url`, for a registered site. Needs Betterleaks (`vsg setup`). Uses the network. At Launch level it also asks the key's provider whether the key still works, unless you pass `--no-validate`.

## What leaves your computer

Ordinary requests to your site. At Launch level a found key is also sent to the provider that issued it, to ask whether it still works, unless you pass `--no-validate`. A live check cannot run with `--offline`.

## Limits

- Only the entry page you give and the scripts from the same site that it refers to. Pages behind a sign-in are not visited. It guesses no addresses, so it needs no ownership proof.
- At most 200 scripts and 50 MB. If anything cannot be read, the check counts as not run.
- Keys of unknown shapes, or keys split into pieces or encoded, can be missed.
- Scripts from other websites are not read.
