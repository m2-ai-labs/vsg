# service-role-browser

Finds a Supabase client made with the service-role key in code that ships to the browser or app. Behavior spec: `docs/checks/service-role-browser.md`. Applies when the project uses Supabase.

## What it finds

| Result | Rule | Gate |
| --- | --- | --- |
| Client in browser code, or in a module it imports | `supabase-service-role-in-browser` (critical, high) | blocks |
| Could not decide | `supabase-service-role-unverified` (medium, low) | never blocks |

One item per file, subject `file:<path>`. Every file that creates a Supabase client is listed in `subjects`; when nothing is reported, so is a browser file that now hands the work to the app's own server.

A client key that VSG cannot trace to a value it knows is "could not verify", never safe. Which code counts as browser code, and which names count as the master key, are listed in the spec.

`browser.mjs` (what ships to the browser) and `trace.mjs` (where a value comes from) are also used by `ai-key-browser`.

## Limits

- Only `createClient`, `createBrowserClient` and `createServerClient` imported from the Supabase packages. A client built by your own or a third-party wrapper, `auth-helpers` factories and raw REST calls with the key are not seen.
- A key passed into a factory as a parameter is not traced back to its callers: it is "could not verify".
- A module that browser code loads in a way no import names (`import.meta.glob`, package `exports` maps, a linked folder) may be missed. `.astro` files and scripts inside HTML files are not read.
- A Webpack or other bundler project without React, Vue, Svelte, Vite, Angular, Parcel or a similar package (for example a plain extension) is not treated as browser code.
- A module that a barrel file re-exports but the importing file does not ask for is not followed.
- A header built from a name ending in "token" (not service, admin, secret or master) is taken for the signed-in visitor's token.
- Test files (the shared rule in `_lib/test-files.mjs`) are not judged.
- When a run reports anything at all, a file that no longer creates a client is "cannot verify" on retest.
