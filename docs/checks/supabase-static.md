# supabase-static: what anyone can read or change in the Supabase database and storage

Supabase puts an API in front of the database that anyone holding the public "anon" key can call. Row level security (RLS, the database rule that decides which rows each person may read or change) and the policies on each table are what stand between that API and the rows. This check reads the project's SQL files, works out the final state, and reports what is open. SQL is read, never run, and no database is contacted unless the advisor import is configured.

Category `supabase`. The launch gate blocks a supabase finding of severity High or Critical.

## Input

### Which files are read

Every folder named `supabase` holds one database. Its files are applied in this order:

1. Drizzle and Prisma migrations for Postgres, in a project that uses Supabase (see "Drizzle and Prisma"). They create the tables, so they come first.
2. `supabase/migrations/**/*.sql`, including sub-folders, in file-name order.
3. `supabase/schema.sql`, then `supabase/schemas/**/*.sql` in name order. When migrations also exist, a `create table` or `create view` here for an object that already exists is read as a repeat and keeps its state.
4. The table definitions of `supabase/seed.sql` (only `create`, `alter`, `drop`, `grant`, `revoke` and `do`).

A project "uses Supabase" when it has a `supabase/config.toml`, a `supabase/migrations/` file, or a `@supabase/*` or `supabase` package.

A folder is a copy for reading (findings Medium, non-blocking, titled "(reference copy)") when its path holds a folder named `docs`, `examples`, `fixtures`, `test`, `tests`, `node_modules`, `reference`, `templates` or `*-reference`. `apps/docs` and `packages/docs` are real apps, not copies.

Files are read with the shared limits (1 MiB a file, 64 MiB a run). A migration that is not read makes the check degraded. A `seed.sql` over 1 MiB is sample data for a local database: it is not read and does not degrade the check.

### Data-only SQL is skipped

Statements that cannot change who reaches what are skipped knowingly and never degrade the check: `insert`, `update`, `delete` and `merge` on any table other than `storage.buckets`, `select`, `comment`, `truncate`, `copy` with its data, `set`, transaction statements, indexes, types, extensions, sequences, triggers and similar (the full list is in the check's README). A statement VSG does not know is skipped the same way unless it holds one of the words create, alter, drop, grant, revoke, policy, function, security, disable or schema.

A statement that could change who reaches what and cannot be read, or a file that ends inside an unclosed string or comment, makes the check degraded (`degraded: true`, reason starting `degraded: `), so the verdict is INCOMPLETE and nothing in that database is listed as safe.

### Which schemas are exposed

A schema is a named folder of tables. The exposed ones, the ones the public API serves, are:

- `public` and `graphql_public`, always;
- every schema listed in `[api] schemas` of that Supabase folder's `config.toml`;
- every schema the application code picks with `.schema('name')` written as a literal.

Supabase's own schemas (`auth`, `storage`, `extensions`, `vault`, `net`, `cron`, `realtime`, `information_schema`, `pg_*`) are never added.

A schema other than `public` and `graphql_public` is only reachable once visitors are granted access to it. A table there with RLS off blocks only when the SQL grants `anon`, `authenticated` or `public` something that names the schema (`grant usage on schema`, `grant ... on all tables in schema`, a grant on a table of that schema, or default privileges in it). Without such a grant the table is "could not verify".

## Rules

"Blocks" means severity High. "Could not verify" items are severity Medium, confidence Low, marked `unverified`, and never block.

| Rule | Severity | Blocks |
| --- | --- | --- |
| `supabase-rls-disabled` | High | yes |
| `supabase-policy-allows-everyone` | High | yes |
| `supabase-policy-any-signed-in-user` | High | yes |
| `supabase-public-bucket` | High | yes |
| `supabase-definer-search-path` | High; Medium for a new-row trigger | yes; no for a new-row trigger |
| `supabase-definer-no-caller-check` | High | yes |
| `supabase-view-bypasses-rls` | High | yes |
| `supabase-storage-policy-open` | High or Medium (see below) | only when High |
| `supabase-policy-public-profile` | Info | no |
| `supabase-rls-unverified`, `supabase-policy-unverified`, `supabase-bucket-unverified`, `supabase-view-unverified`, `supabase-definer-unverified` | Medium | no |

With `--extended`, an access token and a project ref, the Supabase security advisors are imported as well (tool `supabase-advisor`).

### `supabase-rls-disabled`

A table in an exposed schema, still reachable by `anon` (a visitor who is not signed in) or `authenticated` (any signed-in user), for which no statement turns RLS on, or whose RLS was turned off again. A `disable row level security` on a `public` table these files do not create is reported too. This blocks whatever the table is called. A table all of whose access is revoked from both roles, or that is later dropped, is not reported.

### Policy conditions

- **True for everyone**: `true`, `1 = 1`, `true = true`, `not false`, `(select true)`, `true::boolean`, a column or call compared with itself, `id` / `user_id` and similar `is not null`, `auth.jwt() is not null`, `auth.role() is not null`, a role list that includes `anon`, and any `or` with one of these.
- **Any signed-in user**: `auth.uid() is not null`, `auth.role() = 'authenticated'` (also in a list without `anon`), `auth.jwt() ->> 'role' = 'authenticated'`, and anything decided by `user_metadata`, which every user can change for their own account.
- **Refers to the caller**: contains `auth.uid()`, `auth.jwt()`, `auth.email()`, `current_setting('request.jwt...')` or a call to a function from these files whose body does.

A condition true for everyone on a policy for signed-in users only counts as "any signed-in user". Only permissive policies count. A restrictive policy that refers to the caller, on the same command and role, turns a wide hit into "could not verify".

### `supabase-policy-allows-everyone` and `supabase-policy-any-signed-in-user`

On a table in an exposed schema with RLS on. The first rule is for visitors who are not signed in, the second for any signed-in user.

- **Open reading** (`select`) blocks only when the table looks private (see "The two guesses") and is not listed in `publicTables` of `vsg.config.json`. On a shared-looking table it is not reported, except: a log table is "could not verify", and so is an open read by visitors of a table whose columns these files do not show.
- **Open change or delete** (`update`, `delete`, `all` with a wide `using`) blocks on every table. `publicTables` does not cover this.
- A policy for visitors on `update`, `delete` or `all` whose `using` never names the caller and calls no function (for example `status = 'open'`) is reported as letting everyone change or delete rows.
- **Open adding** (`insert`, or `all` by its `with check`) is not reported when nobody can read the table (a contact or waitlist form) or the table is in `publicTables`. It blocks when the table has an owner or team column, the condition uses `user_metadata`, or visitors who are not signed in may add any row. Otherwise it is "could not verify".

**Starter template ruling for profiles.** A `select` policy open to visitors or to any signed-in user, on a table named `profiles` or `public_profiles` whose columns are all known and none private-looking, is `supabase-policy-public-profile`: severity Info, the table counts as safe, and the finding lists the columns everyone can read.

### `supabase-public-bucket` and `supabase-bucket-unverified`

A public storage bucket named `avatars`, `public`, `images`, `logos` or `assets` is safe. A public bucket whose id contains `private`, `invoice`, `receipt`, `document`, `doc`, `contract`, `upload`, `attachment`, `medical`, `patient`, `id-`, `passport`, `kyc`, `backup`, `export`, `report` or `user-` (any case) blocks. Any other public bucket, or one whose id or public setting cannot be read, is "could not verify". A private bucket is safe.

### `supabase-storage-policy-open`

Policies on `storage.objects` decide who may use stored files. Only permissive policies for `anon`, `authenticated` or everyone count. `select`, `update` and `delete` are judged by `using`, `insert` by `with check`.

- **A wide condition** (opens every bucket): adding, changing or deleting with a condition that is literally `true` or `1 = 1` is High and blocks. Reading, or a wide condition written another way, is Medium and does not block. A conditional one is "could not verify".
- **A condition that only names a bucket** (opens every file in it): High and blocks when the bucket looks private (matches the private names above and is not in the safe list). Otherwise "could not verify".
- **Starter template rulings**, not reported: reading a bucket named in the safe list; a signed-in user uploading into any bucket; anyone uploading into a safe-list bucket; reading a bucket that is itself public (the bucket rules cover it). A policy that limits files by folder, owner or a function is taken as limited, so the usual avatar policies are not reported.

### `supabase-definer-search-path`

A function in an exposed schema, marked `security definer` (it runs with its owner's rights), that visitors may execute and that has no fixed `search_path`. The usual new-row trigger (returns `trigger`, only inserts rows built from `new.id`, visitors cannot call it) is Medium and does not block.

### `supabase-definer-no-caller-check` and `supabase-definer-unverified`

A `security definer` function in an exposed schema that visitors may execute, is not a trigger, never refers to the caller and never checks the role (`auth.role()`, `session_user`, `current_user`, `current_setting('role')` or a `request.` setting).

- Blocks when it returns rows from `auth.users` (the table of every account), or takes input and deletes rows, writes to the `auth` schema, or changes `role`, `is_admin`, `plan`, `tier`, `credits` or `balance`.
- "Could not verify" when it writes anything else, or returns rows from a table that has RLS.

### `supabase-view-bypasses-rls` and `supabase-view-unverified`

A view in an exposed schema, without `security_invoker`, that visitors may read and that reads, directly or through other views, a table with RLS or a table in `auth` or `storage`. A materialized view counts the same. It is not reported when the table underneath is shared data everyone may already read (no owner or team column, no private-looking column or name, not a log table). A view that reads something VSG did not see being created is "could not verify".

The repair is a decision, because a view may be meant for everyone: keep reading and take away `insert`, `update`, `delete` and `truncate`; or set `security_invoker = true`, after which the table's policies apply to readers; or revoke everything from the browser roles. A public bucket's repair says the same way what making it private breaks.

In application code, a `.from('name')` inside a comment or inside a string (code the app writes for somebody else) names no table of this app.

## SQL built while it runs

A plain statement in a DO block applies as if it stood in the file. Inside `if`, `case`, an exception handler, a conditional loop or after an early exit, VSG cannot tell that it runs: the table or policy is "could not verify".

`execute` of text built only from literals is applied like a plain statement (`||`, `format()` with `%I %s %L`, `concat`, `quote_ident`, `quote_literal`). A function's parameters are filled in when a call passes only literal values.

Loops whose body is only `execute` and `raise` are read without running them:

- over a literal list of names (`foreach ... in array array[...]`, a variable that holds one list, `unnest`, `values`): applied to exactly those tables;
- over `pg_tables` or `information_schema.tables` for one or more schemas: applied to the tables that exist at that point, after working out filters on the table name (`=`, `<>`, `in`, `not in`, `like`, `ilike`, `not like`);
- a schema loop that joins its text with `||` instead of `format()`: those tables are "could not verify".

**When a table stays blocking.** If SQL that VSG cannot read may turn RLS **on**, and it cannot tell for which tables, a table with no statement of its own **stays `supabase-rls-disabled` and blocks**. The finding says VSG saw such SQL; one plain statement for the table settles it. This keeps unreadable SQL from hiding an open table. If unreadable or conditional SQL may turn RLS **off**, a protected table becomes "could not verify". Policies created by unreadable SQL are `supabase-policy-unverified`.

A function the SQL calls is followed. A function that is never called but can turn RLS off makes the tables "could not verify". A function run by an event trigger that enables RLS covers tables created afterwards. A DO block that runs SQL with no readable text at all makes the check degraded.

## Drizzle and Prisma

Read only in a project that uses Supabase: `prisma/migrations/*/migration.sql` (skipped when `migration_lock.toml` names another database), and `.sql` files under `drizzle/` or the `out` folder of `drizzle.config` (skipped for MySQL and SQLite). Only the SQL is read, not the schema files. They are added to the nearest Supabase folder.

Whether a table they leave without RLS **blocks** or is **"could not verify"** depends on the second guess below.

## The two guesses

Neither can be read from the SQL with certainty. These are the exact rules.

### 1. Does a table look private?

It matters only for open **reading** (and views over the table). Open changing, deleting and missing RLS block on every table.

Names are compared after writing camel case with underscores and ignoring case for table names: `userId` is `user_id`, `ApiKey` is `api_key`. A table looks private when **any** of these holds:

1. It has an **owner column**: `user_id`, `owner_id`, `author_id`, `created_by`, `profile_id`, `account_id`, `member_id`, `customer_id`, `uid`, `sender_id`, `recipient_id`, `receiver_id`; or it is named `profiles` or `users` and its single primary key is a `uuid`.
2. It has a **team column**: `org_id`, `organization_id`, `team_id`, `workspace_id`, `tenant_id`, `company_id`, `clinic_id`, `project_id` or `account_id`.
3. It has a **private column**: `email` / `email_address` / `e_mail`, `phone` / `phone_number`, `ssn`, `password` / `password_hash`, `secret`, `token`, `api_key`, anything ending `_secret`, `_token` or `_password`, anything starting `card_` or `medical_`, `date_of_birth`, `birth_date`, `dob`, `salary`, `iban`, `tax_id`, `home_address`, `stripe_customer_id`, `stripe_subscription_id`, `diagnosis`, `credits`, `balance`.
4. Its **whole name** is `customer(s)`, `patient(s)`, `invoice(s)`, `payment(s)`, `payment_method(s)`, `secret(s)`, `api_key(s)`, `credential(s)` or `medical_record(s)`. A longer name that only contains one of these (`payments_methods_catalog`) does not count.

Then, in this order: a `profiles` table with no private column is the Info item above, even though it has an owner column. A table that looks private blocks. A **log table** that does not look private (named `logs`, `audit_log(s)`, `activity_log(s)`, ending `_logs` or ending `_log`) is "could not verify". Any other table is shared data and an open read is not reported. So `profiles(id, username, avatar_url)` is information only, a `settings(key, value)` table passes, and `settings(user_id, theme)` blocks.

### 2. Is the Drizzle or Prisma database the Supabase one?

Env files are those whose name starts with `.env`. Commented lines are ignored. The first line that applies decides:

1. An env file holds a `postgres://` address on a Supabase host (`supabase.co`, `.com`, `.in`) or on the local Supabase port (`127.0.0.1:54322`, `localhost:54322`): **yes**.
2. One of the Drizzle or Prisma tables is read by the code with `.from('name')`, or has a policy written in other SQL, or the Drizzle or Prisma SQL uses `auth.uid()` or `auth.users`: **yes**.
3. Another database is named: an env file holds a `postgres://` address that is not a Supabase one (a blank to fill in, such as `HOST`, `[host]`, `example.com` or the line `prisma init` writes, does not count), or a `package.json` depends on `@neondatabase/serverless` or `@vercel/postgres`: **no**.
4. The Supabase folder has a `config.toml`, migrations or schema SQL: **yes**.
5. Otherwise (a `@supabase/*` package only, or only the web address `https://....supabase.co`, which is used for sign-in too): **no**.

**Yes**: a table without RLS blocks. **No**: it is "could not verify". So a Neon or plain Postgres project that uses Supabase only for sign-in does not block, also when it has a `config.toml`; a Prisma project whose example `DATABASE_URL` points at Supabase does.

## Tables the code uses that no SQL creates

When there is SQL to read, tables the code names with `.from('name')` that no SQL creates, and tables created only in other `.sql` files, are listed in **one** non-blocking `supabase-rls-unverified` item with subject `project:supabase-tables-without-sql`. The names are in alphabetical order.

When one of them gets a migration, the new table is judged on its own, under its own subject. The list item stays while any table is left on it. A comparison of two runs never calls the list item fixed, because a later run cannot tell a table that was protected from one whose use was only removed from the code; it says to check by hand. The new table's own result shows whether it is protected.

## A project with no SQL

The project uses Supabase and there is no SQL under `supabase/` to read: one `supabase-rls-unverified` item, subject `project:supabase-database`, titled "Could not verify: VSG found no migrations, so it cannot tell whether your tables are protected". It lists the tables the code uses when there are any, and mentions Prisma when the project has it. A project that uses Supabase only for sign-in gets this item and is not INCOMPLETE because of it. A comparison calls it fixed only when SQL was read in full and no table the code uses is left without SQL.

## Subjects

`table:<schema>.<name>`, `view:...`, `function:...`, `bucket:<id>`, `policy:<schema>.<table>/<policy name>`, `project:supabase-database` and `project:supabase-tables-without-sql`. The finding `key` is `<ruleId>:<subject>`. Policy rules judge a table's policies together, so their findings carry the table as subject. The result lists every object examined as `vulnerable`, `safe` or `unverified`. When a repository holds several databases, subjects end in `@<supabase folder>`; reference copies always do.

## Limits

- Changes made by hand in the Supabase dashboard are not seen. Tables made there are noticed only when the code names them with `.from('name')` as a literal.
- Tables declared only in a Drizzle or Prisma schema file, with no migration SQL, are not read. MySQL and SQLite migrations are skipped.
- A migration file over 1 MiB (for example one holding a large data load) is not read and makes the check degraded.
- Column-level privileges are not modeled. `grant` statements built while the SQL runs are ignored.
- A condition that names the caller is trusted, even if it compares the wrong column or does not tie a subquery to the row. `auth.uid() is null` is not reported.
- Less obvious always-true comparisons (`2 > 1`, `coalesce(x, true)`, `case ... end`) are not recognized.
- A restrictive policy that checks the caller turns a wide policy into "could not verify"; VSG does not work out whether it is enough.
- "Looks private" goes by column and table names only. A shared-looking table with private content under other names, readable by everyone, is not reported. A public table with an owner column (for example products with a `user_id`) is reported until it is listed in `publicTables`.
- "Is it the Supabase database" goes by env files, packages and code. When two databases are named and one is Supabase, the Drizzle or Prisma tables are judged as Supabase. A project on another database that says so only outside these places, with a Supabase folder, is judged as Supabase.
- A `security definer` function with a fixed `search_path` that only returns a single value is not reported. A function that leaves part of the check to a helper VSG cannot follow may be reported or missed.
- Storage buckets declared only in `config.toml` or code are not read.
- A loop with conditions in its body, or over another query, is not applied: its tables block until each has its own statement.
- Function overloads are matched by argument types; `int` and `integer` count as the same, rarer spellings do not.
- A schema file that no longer matches the migrations is applied after them and can report something a migration already fixed.
