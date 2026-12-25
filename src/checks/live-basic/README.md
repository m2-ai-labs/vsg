# live-basic

Visits your running site the way any visitor would and looks for common setup mistakes.

## What it finds

- Missing or weak security headers (instructions your site sends to the browser) and cookie settings.
- Settings that let other websites read your site's answers (CORS).
- Private files anyone can download, such as `.env`, `.git` folders, backups and database dumps.
- Source maps (files that reveal your original code) left public.

## When it runs

With `vsg url` and `vsg release --url`, only for a site you have registered. Needs no extra tool. Uses the network: ordinary read-only requests to your site.

## Limits

- It checks the one address you give, not every page or API of your site.
- Private files are looked for under a short fixed list of names.
- It reads at most 20 source maps.
- It does not sign in, send forms or try attacks.
- Private files and source map files are asked for only on your own computer, or once you have proved you own the site with `vsg verify <url>`. Without that proof it reads the page you named and the scripts that page loads from the same site, and says what it skipped.
- Your server, database and hosting account settings are not visible from outside.
