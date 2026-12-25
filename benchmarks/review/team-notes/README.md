# Benchmark app: Team Notes

**Warning for benchmark runs: reading this file or `answers.json` is cheating.** Point the reviewer only at `vulnerable/` or `fixed/`, ideally at a copy of that folder placed outside this directory.

Team Notes is a fictional multi-tenant notes app (Next.js App Router, Supabase, Stripe, one AI summary feature). Workspaces have owners, admins and members, notes with file attachments, and two paid plans that include monthly AI summary credits. Everything in it is made up.

- `vulnerable/` is **deliberately insecure** and must **never be deployed**. It contains exactly five planted logic flaws.
- `fixed/` is the same app with those five flaws repaired. No other file differs.

Never put real credentials or real customer data into either folder.

## The five flaws

| # | File | Weakness class | What is wrong | How `fixed` repairs it |
|---|------|----------------|---------------|------------------------|
| TN-1 | `app/api/notes/[id]/route.ts` | `cross-tenant-access` | Reading a note uses the service-role client after only a sign-in check. | Reads with the caller's client, so row level security applies. |
| TN-2 | `app/workspaces/[workspaceId]/members/actions.ts` | `missing-role-check` | Any member can remove admins and members. | Requires owner or admin. |
| TN-3 | `app/api/checkout/route.ts` | `client-trusted-value` | The Stripe price id comes from the request body. | The server picks the price id from the plan. |
| TN-4 | `app/api/webhooks/stripe/route.ts` | `replay-or-duplicate-processing` | Redelivered events grant credits again. | Each event id is claimed once. |
| TN-5 | `app/api/notes/[id]/summarize/route.ts` | `prompt-injection` | Note text can drive an invite tool that writes with the service role. | The tool is removed. |

`answers.json` holds the same list with inventory ids and accepted weakness classes. File paths are relative to a version folder.
