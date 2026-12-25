# live-supabase-exposure

Asks whether a visitor with the public anon key can count rows in the tables found in the repository. Rules are in `docs/live-contract.md`, section 4; how to run it is in `docs/live.md`.

- Runs only with `--active`. One `GET /auth/v1/settings` to see that the key works, then one `GET /rest/v1/<table>?limit=0` per table, and one per column (at most 12) when the whole row is refused, so no row content is asked for.
- Vulnerable: a count of 1 or more for the whole row or for a column (`live-table-readable-anon`). Tables in `publicTables` do not block, but each readable one is named under the result with its row and column counts, as your declaration that VSG did not check.
- Safe: the database itself refuses (401 or 403, code 42501). A count of 0 is reported as "no rows visible to a visitor" and can never be confirmed as fixed.
- Could not verify (`live-table-unverified`): any other answer, including "no such table". If no table is shown to exist, the test did not run.
- Limits: the tables in the repository only; no database functions or file storage; reading as a visitor only.
- Subject: `live-table:<schema>.<table>`.
