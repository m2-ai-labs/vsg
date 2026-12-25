# Supabase: RLS, service role and storage

OWASP Top 10:2025: A01 Broken Access Control, A02 Security Misconfiguration. vsg's Supabase static check already looks for tables without row level security and exposed keys. Your job is the judgement it cannot make: whether the policies match the product's rules, and whether code bypasses them.

## Where to look

- `supabase/migrations/*.sql`, `supabase/config.toml`, `supabase/functions/*/index.ts`, `supabase/seed.sql`.
- Client creation: `createClient(` calls, `createServerClient`, `createBrowserClient`, and which key each receives.
- Server code using `SUPABASE_SERVICE_ROLE_KEY` (it bypasses every policy).
- Storage bucket definitions and `storage.objects` policies.
- SQL functions marked `security definer`, and `rpc()` calls.

## What to check

1. **Every table in `public` has RLS enabled and at least the policies the product needs.** A table with RLS on and no policy denies everything, which is safe. RLS off on a table the API can reach is open to anyone holding the public anon key.
2. **Policies express the tenancy rule.** A policy that says `using (true)` or only `auth.role() = 'authenticated'` lets any signed-in user read every row. The tenant column (`org_id`, `user_id`) must be compared to the caller (`auth.uid()` or a membership lookup).
3. **Write policies have `with check`.** An `update` policy with only `using` lets a user move a row to another tenant. Insert policies need `with check` tying the new row to the caller.
4. **Policies trusting user-editable data.** Never use `auth.jwt() -> 'user_metadata'` for authorization: users can edit it. Roles belong in `app_metadata` or a server-controlled table.
5. **Service-role client in request handlers.** If a route uses the service-role client, RLS no longer protects anything, so the code must do the tenant and role checks itself (see `access-control.md`). The service-role key must never reach the browser, a `NEXT_PUBLIC_` variable, or an Expo bundle.
6. **`security definer` functions** run with the owner's rights. They need `set search_path = ''`, must check the caller, and should not be executable by `anon` unless intended. Review `grant execute` statements.
7. **Views** bypass RLS by default (they run as the owner). Look for `security_invoker = true` (Postgres 15+) or a re-implemented filter.
8. **Storage.** Public buckets expose every object to anyone. Private buckets need policies tying the object path to the caller (`(storage.foldername(name))[1] = auth.uid()::text`). Check signed URL lifetimes and whether upload policies restrict path, size and type.
9. **Sensitive columns exposed through `select`.** If a table holds both public and private fields, a column-level split (separate table or view) is safer than relying on the client to ignore fields.
10. **Auth settings visible in code or config.** Disabled email confirmation, open sign-ups for an invite-only product, long JWT expiry, or redirect URL wildcards in `config.toml`.
11. **Realtime and database webhooks.** Realtime respects RLS only on tables where it is enabled; check broadcast channels for tenant-specific data without authorization.

## What safe looks like

```sql
alter table public.documents enable row level security;
create policy "members read" on public.documents for select to authenticated
  using (exists (select 1 from public.memberships m where m.org_id = documents.org_id and m.user_id = (select auth.uid())));
create policy "members add" on public.documents for insert to authenticated
  with check (created_by = (select auth.uid())
    and exists (select 1 from public.memberships m where m.org_id = documents.org_id and m.user_id = (select auth.uid())));
```

A table with row level security on and no policy is closed to client keys. That is safe; cite the `enable` line.

## What a finding looks like

```sql
create policy "read documents" on public.documents for select to authenticated using (true);
create policy "update own profile" on public.profiles for update using (id = auth.uid());  -- profiles has a role column
```

The first lets every signed-in user read every tenant's rows. The second restricts the row but not the column, so a user can make themselves an admin unless a column grant or trigger prevents it.

**Weakness classes:** `insecure-database-policy` (table items), `insecure-storage-policy` (bucket items), `cross-tenant-access` or `missing-ownership-check` (a route that bypasses correct policies), `secret-exposure` (service-role key reachable by a client).

## Prove it

A test that reads the migration text proves nothing beyond the citation. If the project has a local database or pgTAP setup, run a test that acts as user B against user A's row and reports through the proof helper (a non-Node test prints the `VSG-PROOF` line itself). Otherwise use `{ "type": "none" }` and state in the scenario that the policy was read, not executed. For a route that uses the service-role client, call the handler with fakes as in `README.md`, section 10.

## Severity guidance

- **Critical**: RLS off or `using (true)` on a table with other users' private data; service-role key in client code or a public env var.
- **High**: policy lets a signed-in user read or write other tenants' rows; `security definer` function callable by `anon` that changes data; public bucket holding private files.
- **Medium**: missing `with check` on a table where the tenant column is not user-editable in practice; overly broad grants with no sensitive data; auth settings weaker than the product needs.
- **Observation, not a finding**: missing indexes on policy columns (performance), unnamed policies, permissive policies nothing can use.

## Common false positives

- Tables listed in the product's `publicTables` setting, and reference data meant to be public.
- RLS enabled in a later migration than the table creation. Read the whole migration set, not one file.
- The anon key and project URL in client code. They are designed to be public. The service-role key is the secret.
- `security definer` helper functions that only return a boolean for use inside policies, with a fixed `search_path`.
- A service-role client in a cron job, webhook or admin script that never handles end-user requests, as long as it checks what it acts on.
