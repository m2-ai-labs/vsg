# service-role-browser: Supabase service-role client in browser code

The service-role key bypasses every row level security policy. A Supabase client created with it must only exist on the server. If it is created in code that ships to the browser, every visitor gets full access to the database.

Category `supabase`. Applies when the project uses Supabase.

A file is **browser code** when any of these holds, or when browser code imports it (through any number of project imports, including re-exports, `await import()` and `new Worker(new URL(...))`):

- it starts with the `'use client'` directive, is a `.vue` or `.svelte` file, or is a web worker (`self.onmessage`, `self.postMessage`, `importScripts`, or a `.worker.` name);
- it is a `.js` file under a `public/` folder, or an HTML file of the project loads it with `<script src>`;
- Next.js: a file under `pages/` (not `pages/api/`, not `_document`) with a default export;
- Remix and React Router: a file under `app/routes/` (or `app/root`) with a default export;
- Nuxt: files under `composables/`, `plugins/`, `utils/`, `stores/`, `middleware/`, `layouts/`, `pages/`, `components/` (at the root, under `app/` or `src/`);
- SvelteKit: `+page` and `+layout` load files without `.server`;
- TanStack Start: a file that calls `createFileRoute` or `createRootRoute` (server function handlers and server route handlers inside it are not browser code);
- Astro and the other frameworks with their own server: a file under `components/` with an event handler or a React client hook;
- a file under `components/`, `hooks/`, `pages/` or `app/**/page.*` that uses `useState`, `useEffect`, `useRef`, `useContext` or `useReducer`;
- in a package with `react`, `vue`, `preact`, `solid-js`, `expo`, `react-native`, `vite`, `@angular/core`, `react-scripts` or `parcel` (or `svelte` with `vite`) and no server side of its own: every source file outside server folders, config files and plainly server code. When the bundle starts in `src/` (an `index.html` that loads `/src/...`, Create React App, Angular), files outside `src/` and `public/` count only when something imports them.

A `'use server'` line is honoured only where a framework acts on it (`next`, `waku`, the React server-component plugins). In a Vite, Remix or other app it means nothing.

Which files are tests, and so not looked at, is the shared rule in `src/checks/_lib/test-files.mjs`. `app/tests/[id]/page.tsx` is a page, not a test.

A **client** is a call to `createClient(...)` from `@supabase/supabase-js` (or `createBrowserClient`/`createServerClient` from `@supabase/ssr`), also when the library is loaded from a script host. Its key (the second argument, and any `apikey` or `Authorization` header in the options) is one of:

- **the master key**: an environment read whose name has `SERVICE_ROLE`, `SERVICE_KEY`, `SERVICE_TOKEN`, `SERVICE_SECRET`, `SECRET_KEY`, `SUPABASE_SECRET`, `ADMIN_KEY`, `ADMIN_TOKEN`, `ADMIN_SECRET`, `MASTER_KEY` and the like (any case), or an `sb_secret_` key or a `service_role` token written in the code. A name that also says `ANON` or `PUBLISHABLE` is the public key;
- **public**: a name with `ANON` or `PUBLISHABLE`, other text written in the code, the typed input of the person using the page, or in a header the signed-in visitor's token;
- **untraced**: anything else.

The value is followed through variables, imports, settings objects at any depth, helpers that return their argument, class fields, and `.replace`, `.trim`, `.toString`.

## Vulnerable: rule `supabase-service-role-in-browser`

Severity `critical`, confidence `high`. One finding per file that creates the client, located at the call.

1. A client with the master key created in a browser-code file.
2. A client with the master key created in a module that browser code imports (report the module, and name the browser file in the description).

## Safe

1. A client in a file that starts with `import 'server-only'`, or under `app/api/`, `pages/api/`, `server/`, `lib/server/`, `supabase/functions/`, `scripts/`, in a `route.*` file, or in a `'use server'` file, when no browser code imports it. A module that only server files import is safe in a package with a server framework.
2. A client whose key is public, in browser code.
3. A type-only import of the module from browser code (`import type`).
4. Code the framework removes from the browser bundle: `getServerSideProps`, `getStaticProps`, `getStaticPaths`, `loader`, `action`, TanStack server functions, and helpers of the same file that only those call.

## Ambiguous: rule `supabase-service-role-unverified`

1. A client in browser code whose key is untraced, or whose options cannot be read.
2. A client with the master key in a shared module that has no `server-only` import and exports both it and an anon client, when no browser code imports it today.
3. A client with the master or an untraced key whose module is imported by a file VSG could not parse.
4. A client inside a `typeof window` test in browser code.

## Subjects and the retest

`file:<path>` for every file that creates a client. When a run reports nothing, a browser file that calls the app's own address (or imports a server action, or calls a backend whose address is a setting, while server code of the project creates the master client), and that pulls in no client, key setting or key, is also listed as safe. That is what lets a retest confirm a repair that moved the work to the server.

## Limits

- Only the three client makers above. A client built by your own or a third-party wrapper, `auth-helpers` factories and raw REST calls with the key are not seen.
- A key passed into a factory as a parameter is not traced back to its callers: it is "could not verify".
- A module that browser code loads in a way no import names (`import.meta.glob`, package `exports` maps, a `.astro` file, a linked folder) may be missed. Scripts inside `.astro` and HTML files are not read.
- A Webpack or other bundler project with none of the packages listed above (for example a plain extension) is not treated as browser code.
- A module that a file re-exports but the importing file does not ask for is not followed, although a bundler without `sideEffects: false` may still include it.
- A header value built from a name ending in "token" (not service, admin, secret or master) is taken for the visitor's token.
- Does not know which environment variables the host actually exposes: a server-named variable is `undefined` in the browser, so the usual outcome is a broken client, not a leak, unless the build copies it in. The finding still matters because the code is one rename away from shipping the key.
- When a run reports anything at all, a file that no longer creates a client is "cannot verify" on retest.
