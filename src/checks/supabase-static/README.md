# supabase-static

Reads the project's SQL migrations and reports database and storage access that is open to visitors. No code is run and no database is contacted unless the advisor import is configured. The full behavior is in `docs/checks/supabase-static.md`.

## What it finds

A "schema" is a named folder of tables inside the database. The "exposed" schemas are the ones the public web API serves: `public`, `graphql_public`, those listed in `[api] schemas` of `supabase/config.toml`, and any the code picks with `.schema('name')`.

| Rule | Meaning | Blocks |
| --- | --- | --- |
| `supabase-rls-disabled` | A table anyone can reach has row level security (RLS) off. RLS is the database rule that decides which rows each person may read or change. | yes |
| `supabase-policy-allows-everyone` | A policy that lets visitors who are not signed in read private rows, or change or delete rows without asking who they are. | yes |
| `supabase-policy-any-signed-in-user` | A policy that lets every signed-in user use other users' or teams' rows, or change any row. | yes |
| `supabase-public-bucket` | A public storage bucket whose name suggests private files. | yes |
| `supabase-definer-search-path` | A `security definer` function (one that runs with its owner's rights) visitors can call with no fixed `search_path`. | yes; not for a new-row trigger |
| `supabase-definer-no-caller-check` | A `security definer` function visitors can call that never checks who is calling and hands out `auth.users`, or deletes rows or changes sensitive columns chosen by the caller. | yes |
| `supabase-view-bypasses-rls` | A view that shows rows the table's policies would hide. | yes |
| `supabase-storage-policy-open` | A `storage.objects` policy that opens every bucket, or every file of a private bucket. | adding, changing or deleting in every bucket with a plain `true`, and any access to every file of a private-looking bucket, block; reading every bucket is Medium |
| `supabase-policy-public-profile` | A `profiles` table everyone may read and that holds no private-looking column. It lists the columns. | no (information) |
| `supabase-rls-unverified`, `supabase-policy-unverified`, `supabase-bucket-unverified`, `supabase-view-unverified`, `supabase-definer-unverified` | VSG could not decide. | no |

With `--extended`, `SUPABASE_ACCESS_TOKEN` and a project ref, the Supabase security advisors are imported as well.

## Which conditions count as open

- Always true: `true`, `1 = 1`, `true = true`, `not false`, `(select true)`, `true::boolean`, a column or call compared with itself, `id` / `user_id` and similar `is not null`, `auth.jwt() is not null`, a role list that includes `anon`, and any `or` with one of these.
- Any signed-in user: `auth.uid() is not null`, `auth.role() = 'authenticated'` (also in a list), and anything decided by `user_metadata`, which every user can change for their own account.
- A table "looks private" when it has an owner or team column, a column such as `email`, `phone`, `token` or `stripe_customer_id`, or a whole name such as `customers` or `payments` (`userId` counts as `user_id`). Open reading blocks only there; an open read of a log table that does not look private is "could not verify". Open changing and deleting blocks on every table.
- `publicTables` in `vsg.config.json` covers open reading and adding, never changing or deleting.

## Supported SQL

Files, applied in this order:

1. Drizzle (`drizzle/`, or the `out` folder of `drizzle.config`) and Prisma (`prisma/migrations/`) migrations for Postgres, in a project that uses Supabase. They are added to the nearest Supabase folder. A table they leave open blocks when the database is Supabase (a Supabase connection string in an env file, the table used through supabase-js, or a Supabase folder with no other database named). Otherwise, for example on Neon with Supabase used only for sign-in, it is "could not verify". The exact order is in the spec.
2. `supabase/migrations/**/*.sql`, including sub-folders, then `supabase/schema.sql`, then `supabase/schemas/**/*.sql`, then the table definitions of `supabase/seed.sql`.

Tables the code reads with `.from('name')` that no migration creates, and tables created only in other `.sql` files, are listed in one "could not verify" item, in alphabetical order. Comparing two runs never calls that item fixed; a table that gets SQL is judged on its own.

Read into the final state:

- `create`, `alter`, `drop` of tables (columns, types, primary keys, RLS, renames, schema moves), policies, functions and procedures (`security definer`, `search_path`, body), views and materialized views (`security_invoker`, the tables they read), event triggers, schemas (drop).
- `grant` and `revoke` on tables, views and functions, and `alter default privileges`.
- `insert`, `update`, `delete` on `storage.buckets` (any column order, several rows, `on conflict`).
- `select ... into` a new table.
- `do` blocks, and functions the SQL calls, including `execute` of text built only from literals (also with `format()`, `||`, `quote_ident()`), and of a function's parameters when the call passes literals.
- Loops whose body is only `execute` and `raise`: over a literal list of names (`array[...]`, a variable holding one, `unnest`, `values`), applied to exactly those tables; or over `pg_tables` / `information_schema.tables` for a schema, applied to the tables that exist at that point. Filters on the table name (`=`, `<>`, `in`, `not in`, `like`, `not like`) are worked out. A schema loop that joins its text with `||` instead of `format()` leaves its tables "could not verify".
- When SQL built at run time may turn RLS on and VSG cannot tell for which tables, a table with no statement of its own stays blocking, and the finding says so.

Skipped knowingly, because they cannot change who reaches what (they never make the check degraded):

- `comment`, `truncate`, `copy` (with its data), `set`, `reset`, `show`, `begin`, `commit`, `rollback`, `savepoint`, `release`, `start`, `analyze`, `vacuum`, `reindex`, `cluster`, `lock`, `notify`, `listen`, `unlisten`, `security label`, `refresh`, `explain`, `values`, `discard`, `prepare`, `execute`, `deallocate`, `declare`, `fetch`, `move`, `close`, `checkpoint`, `load`, `import`, `reassign`
- `insert`, `update`, `delete`, `merge` on any table other than `storage.buckets`
- unknown statements that hold none of the words create, alter, drop, grant, revoke, policy, function, security, disable or schema
- `select`, `call` (only the functions they call from these files are followed)
- `create`, `alter`, `drop` of indexes, extensions, types, domains, sequences, triggers, aggregates, operators, casts, collations, servers, foreign data wrappers, publications, subscriptions, roles, users, groups, languages, statistics, text search objects, conversions, rules, transforms, access methods, tablespaces and databases
- `create schema` without objects inside it, `alter schema ... owner`
- `grant` of a role to a role, and grants on schemas, sequences, types and databases
- psql commands such as `\connect`

A `seed.sql` over 1 MiB is not read (it is sample data for a local database). Anything else that could change protection and cannot be read is listed in the evidence and makes the check degraded: unknown statements, unbalanced or unfinished text, `create foreign table`, `alter schema ... rename`, objects created inside `create schema`, `insert ... select` into `storage.buckets`, SQL that creates tables, views or functions under names known only at run time, and a DO block that runs SQL with no readable text.

## Code layout

`tokenizer.mjs` (comments, strings, names), `statements.mjs` (one statement into the state), `plpgsql.mjs` (DO blocks and function bodies), `state.mjs` (whole files), `expr.mjs` (policy conditions), `project.mjs` (which files, in what order), `rules.mjs` (findings and subjects), `advisor.mjs`, `index.mjs`. `sql.mjs` re-exports the reader. Every part reads its input in one pass or close to it, so a large or odd file cannot stall a scan.

## What it treats as ambiguous

SQL that only runs under a condition, SQL built from variables that may turn protection off, functions that may be run later, policy conditions that call functions the migrations do not define, a wide policy that a restrictive policy narrows, an open insert by signed-in users on a shared table, a policy that opens a bucket whose name says nothing, a log table everyone may read, views that read something VSG did not see being created, public buckets with neutral names, a custom schema the SQL never grants to visitors, and `security definer` functions that write or return rows without checking the caller. A Supabase project with no SQL at all gets one "could not verify" item.

## Limits

- Changes made by hand in the dashboard are not seen. Tables made there are noticed only when the code names them with `.from('name')` as a literal.
- Tables declared only in a Drizzle or Prisma schema file, with no migration SQL, are not read. MySQL and SQLite migrations are skipped.
- A migration file over 1 MiB (for example one holding a large data load) is not read and makes the check degraded.
- Column-level privileges are not modeled. `grant` statements built at run time are ignored.
- A condition that names the caller is trusted, even if it compares the wrong column, sits inside a subquery that does not tie it to the row, or is wrapped in a way not listed above. `auth.uid() is null` (only visitors who are not signed in) is not reported.
- Comparisons that are always true in less obvious ways (`2 > 1`, `length('a') = 1`, `coalesce(x, true)`, `case ... end`) are not recognized.
- A restrictive policy that checks the caller turns a wide policy into "could not verify"; VSG does not work out whether it is enough.
- A table counts as private only by its column and table names. A shared-looking table with private content under other names, readable by everyone, is not reported.
- Whether Drizzle or Prisma migrations run against Supabase goes by env files, packages and code. When both a Supabase and another database are named, they are judged as Supabase.
- A `security definer` function with a fixed `search_path` that only returns a single value (for example "which user has this email address") is not reported. A function that takes part of the check from a helper VSG cannot follow may be reported or missed.
- Storage: buckets declared only in `config.toml` or code are not read, and a policy that limits files by folder or a function is taken as limited.
- A loop with conditions inside its body, or over a query other than the two catalog tables, is not applied. Protected-by-such-a-loop tables then block until each has its own statement.
- A helper function that enables RLS from its parameter is followed only when the call passes literal values.
- Function overloads are matched by argument types; common aliases such as `int` and `integer` are treated as the same, rarer spellings are not.
- A schema file that no longer matches the migrations is applied after them and can report something a migration already fixed.
