# live-supabase-exposure: database rows readable by anyone

A Supabase project's public key is in every visitor's browser. Without row level security (rules in the database that say which rows each person may see) and careful grants (which roles may read which table or column), anyone can use that key to read tables.

Category `supabase`. Runs only with `--active` on a registered and proven site. Applies when the repository names a Supabase project. The full rules are in `docs/live-contract.md`, sections 3 and 4.

## Procedure

1. The project address is `supabase.url` in `vsg.config.json`, else the public address variable in the env files (which must agree). If the site's own scripts name a different project, the test does not run, unless `supabase.url` settles it.
2. The key is a publishable key or an anon key. Secret and `service_role` keys are refused and never sent.
3. `GET /auth/v1/settings` must answer 200, or the check does not run.
4. One `GET /rest/v1/<table>?select=*&limit=0` per table, asking for a count. When the database refuses the whole row, the same for up to 12 columns, one at a time.

## Vulnerable: rule `live-table-readable-anon`

Severity `high`. A count of 1 or more, for the whole row or for a column. A table listed in `publicTables` is information only.

## Safe

The database refuses the visitor (401 or 403 with error code 42501, "permission denied"). A count of 0 is reported as "no rows visible to a visitor; an empty table looks the same". It does not block, but it is never reported as "Fixed".

## Could not verify: rule `live-table-unverified`

Any other answer, including "no such table" (404), or no count. If no table at all is shown to exist, the test did not run.

## Limits

Tables found in `supabase/` or in Prisma or Drizzle files (and views the migrations show). No database functions, no file storage, reading as a visitor only. Subject: `live-table:<schema>.<table>`.
