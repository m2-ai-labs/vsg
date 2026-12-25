# Inventory

`buildInventory(ctx)` lists the parts of an app that an attacker can reach and that the expert review has to account for. The
format is frozen in `docs/review-contract.md`, section 1. It reads source text only: it never runs project code, starts a
process or uses the network. The same source gives the same result.

## What it lists

- **Routes** (`route:<METHOD> <url>`), one per public entry point VSG can name:
  - each exported HTTP method of a Next.js App Router `route.*` file, each file under `pages/api/` and each page with
    `getServerSideProps`;
  - SvelteKit `+server`, `+page.server` and `+layout.server` files, Nuxt `server/api`, `server/routes` and `server/middleware`,
    Astro endpoints, Remix loaders (`GET`) and actions (`POST`);
  - Supabase Edge Functions (`/functions/v1/<name>`) and the database functions the API can call (`/rest/v1/rpc/<name>`, trigger
    functions and functions no API role may execute are left out);
  - `middleware`, `proxy` and `hooks.server` files, written `route:ANY (proxy)`.
- **Server actions**: actions in `'use server'` files and inline actions, including wrapped and re-exported ones from a
  `'use server'` file.
- **Tables**: tables, views and materialized views in the `public` and `graphql_public` schemas and any schema added under `[api]`
  in `supabase/config.toml`, as they stand after all migrations; `storage.objects` when it has policies; and tables that only a
  Prisma or Drizzle schema file or a `.from('name')` call in the code names (`detail.source`).
- **Buckets**: storage buckets created in the migrations, declared in `config.toml` or created with `createBucket`.
- **Areas**: review topics that no single file owns, and the `area:entry-points...` items below.
- **Environment variables**: names read by source code or listed in example files such as `.env.example`. Values are never read
  and real `.env` files are not opened. These items do not need a review.

A route file VSG cannot parse, or whose methods it cannot list, still appears once as `ANY`, marked `unparsed` or `unresolved`.
A `'use server'` file it cannot parse appears as one action named `unparsed`.

## Handlers that cannot be listed one by one

Each kind that is detected adds one required area item whose `detail.files` names the files to open: `area:entry-points`
(handlers registered in code: Express, Hono, Fastify, Koa, NestJS, Node, Bun, Deno, WebSockets, Firebase functions, Python web
frameworks), `-trpc`, `-graphql`, `-workers`, `-convex`, `-firestore-rules` and `-jobs`. When a project declares a server
framework and VSG finds no route, action or entry point at all (middleware does not count), `area:entry-points` is added with
`detail.nothingFound`. `area:input-handling` and `area:privacy-account-recovery` are added whenever there is any server entry point.

## What it does not list

- Pages and server components that load data, other than `getServerSideProps` pages.
- Database triggers, and SQL migrations outside a `supabase` folder that no Prisma or Drizzle schema file describes.
- Tables of other database libraries, and anything set up only in a dashboard or by SQL that is built while it runs.
- Servers in other languages (Go, Ruby, PHP, Java and so on), and mobile or desktop screens.

## Limits

- Payments and AI tags come from what the file itself imports. A route that reaches Stripe or an AI SDK only through your own
  helper file is not tagged.
- Folders the file listing always skips (`node_modules`, `.next`, `dist`, `build`, `coverage` and similar) are skipped even when
  a route folder has one of those names. Folders more than 10 levels deep are not read.
- A source file larger than 1 MiB is not read, so actions and environment names in it are missed.
- Test files are left out. A folder called `test` inside `app/` or `pages/` is a real URL, so it is kept.
- More than 2,000 items to review sets `truncated`, and the review can then never be complete.
