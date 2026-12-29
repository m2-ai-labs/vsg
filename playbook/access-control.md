# Access control and tenancy

OWASP Top 10:2025: A01 Broken Access Control (main), A06 Insecure Design. This is the most valuable area: scanners are weakest here and apps built quickly get it wrong most often. Server-side authorization is the only real control. Hiding a button, a client-side redirect or an unguessable id is not a control.

## Where to look

- Next.js App Router: `app/**/route.ts` (GET, POST, PUT, PATCH, DELETE), server actions (`'use server'`), `pages/api/**`, `middleware.ts`, any `lib/auth*`, `lib/permissions*`, `requireUser`, `requireRole` helpers.
- Supabase: queries made with the service-role client, `rpc()` calls, Edge Functions, storage buckets (see `supabase.md`).
- Python desktop: any local API, IPC or license server call that decides what the user may do.
- Anything taking an id from the URL, query string, body or form: `params.id`, `searchParams`, `formData.get('id')`.

## What to check

1. **Authentication on every entry point.** List each handler and write down how it learns who the caller is. A handler that reads `session` but never rejects a missing one is open. Middleware that only redirects is not enough for API routes called directly.
2. **Object-level checks (cross-tenant reads and writes).** For every handler that loads or changes a record by id: does the query or a following check bind it to the caller's organization or user? "Checks the user is logged in" is not the same as "checks the record is theirs". Look at reads, updates, deletes, exports, downloads, signed URLs and file paths.
3. **Function-level checks (roles).** For admin, billing and destructive actions: is the role checked in the handler, from the server-side session, not from a request field or client-supplied header? Compare sibling routes: if `admin/users` checks the role and `admin/export` does not, that is the finding.
4. **Mass assignment.** Does the handler spread the request body into an update (`update({ ...body })`) so a caller can set `role`, `orgId`, `isAdmin`, `plan` or `price`? Allow-list the fields.
5. **Identifiers that come from the client.** `orgId`, `userId` or `tenantId` taken from the body or a header instead of the session.
6. **Server actions are public endpoints.** Each one needs its own authentication and authorization, whatever page imports it.
7. **List and search endpoints.** Is the tenant filter applied to the list, the count and the search, not only to the detail view?
8. **State-changing GET routes and missing CSRF protection** for cookie-authenticated routes that accept form posts. Next.js server actions have built-in origin checks; custom route handlers do not.
9. **Indirect paths.** Webhooks, cron routes and background jobs that act on a user's behalf: do they verify the record's owner before acting?

## What safe looks like

```ts
const { data: { user } } = await supabase.auth.getUser()
if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
const { data: member } = await supabase.from('memberships').select('org_id, role').eq('user_id', user.id).single()
if (member?.role !== 'admin') return NextResponse.json({ error: 'Forbidden' }, { status: 403 })
await admin.from('projects').delete().eq('id', id).eq('org_id', member.org_id)   // admin client, so the code filters
```

In an app where a user can belong to several organizations, the membership must be looked up for the record's organization, not just the first one found.

## What a finding looks like

```ts
'use server'
export async function renameProject(id: string, input: ProjectInput) {
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Not signed in')
  await admin.from('projects').update({ ...input }).eq('id', id)   // any project, any column
}
```

Two findings on this item: `cross-tenant-access` (the id is not bound to the caller's organization) and `mass-assignment` (the whole argument is written).

**Weakness classes:** `missing-authentication`, `missing-ownership-check`, `cross-tenant-access`, `missing-role-check`, `mass-assignment`, `client-trusted-value`, `excessive-data-exposure`.

## Prove it

Call the real handler as the wrong user and report through the proof helper (full example in `README.md`, section 10). Run the owner's request first as a control. For role checks, call with a `member` session and report `reproduced` only if the admin effect happened.

## Severity guidance

- **Critical**: any signed-in user, or a signed-out one, can read or change every tenant's data at scale, or reach full admin power.
- **High**: a signed-in user reaches the records of some other users or one other tenant, but cannot pick anybody at will. When ids can be counted up or listed, everybody can be reached, and that is Critical. A table that is open to reading, or an address that returns a list, makes ids obtainable.
- **Medium**: the id is a long random value that is never shown to anyone but its owner, or the role check exists but is bypassable only in an edge case.
- **Low**: a real path to a small harm (for example an extra field in a response that tells a user something small about another).
- An inconsistency nobody can use is an observation, not a finding.

## Common false positives

- A tenant check done by a database row-level-security policy while the code uses the user's own client. Confirm which client the query uses before reporting. A service-role client bypasses RLS.
- Shared lookup data (plans, countries, public catalog items) that is meant for everyone.
- A route that is intentionally public (health check, marketing API). Check the product's `publicTables` and route docs.
- A role check performed by a wrapper such as `withAuth(handler, { role })` or `requireRole`. Read the wrapper and confirm it runs before the handler body.
- Admin routes that are guarded correctly. Do not report them because they are privileged; report only missing or weak checks.
