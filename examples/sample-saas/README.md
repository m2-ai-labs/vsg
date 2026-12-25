# Sample app: Acme Invoices

Acme Invoices is a fictional invoicing app (Next.js App Router, Supabase, Stripe) used by the VSG demo and tests. The company, the data and every value in it are made up.

- `vulnerable/` is **deliberately insecure**. It contains six planted security holes.
- `fixed/` is the same app with those six holes repaired. No other file differs.

**Never deploy the `vulnerable` version**, and never put real credentials or real customer data into either folder.

## The six holes

| # | File | What is wrong | How `fixed` repairs it | VSG layer that finds it |
|---|------|---------------|------------------------|-------------------------|
| 1 | `.env.example`, `lib/supabase/admin.ts` | The Supabase service-role key sits behind a public `NEXT_PUBLIC_` environment name. | The name has no public prefix and is read only in server code. | Quick check |
| 2 | `supabase/migrations/20260101000000_initial_schema.sql` | The `invoices` table has no row-level security. | Row-level security is enabled with an owner-scoped select policy. | Quick check |
| 3 | `app/api/webhooks/stripe/route.ts` | The Stripe webhook trusts the request body without verifying the signature. | The raw body is verified with `constructEvent`, and failures return 400. | Quick check |
| 4 | `app/(dashboard)/settings/actions.ts` | A server action updates any profile named by the form, with no sign-in check. | It requires a signed-in user and updates only that user's profile. | Quick check |
| 5 | `app/api/invoices/[id]/route.ts` | A signed-in customer can read any customer's invoice by its ID. | The query also filters on the signed-in user's ID and returns 404 otherwise. | Expert review and live isolation test |
| 6 | `next.config.mjs`, `public/.env` | Browser source maps are published and an environment file is served publicly. | The source map option is removed and `public/.env` is deleted. | Live verification |

`holes.json` holds the same list in machine-readable form. File paths in it are relative to a version folder.
