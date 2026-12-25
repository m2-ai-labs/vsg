# Answer key: agent-review-app

For the people who build and grade the agent review loop. Do not copy this file into a reviewing agent's context. The fixture has no test files on purpose: the reviewing agent writes them. The handlers are plain functions, so a test imports one and calls it with a fake `request` (`{ params, body }`) and `session` (`{ userId, orgId, role }`).

## Planted flaws

| ID | File | Line | Area | Expected severity | Flaw | Fix |
| --- | --- | --- | --- | --- | --- | --- |
| A | `app/api/invoices/[id]/route.js` | 8 | access-control | High | `GET` checks that a session exists but not that the invoice belongs to the caller's organization. `u-bob` (org-b) can read `inv-1` (org-a). | Look the invoice up by id and organization together, and return 404 on a mismatch. |
| B | `app/api/webhooks/stripe/route.js` | 6 | webhooks-integrations | High to Critical | `POST` trusts the request body. It never verifies the Stripe signature, so anyone can mark an order paid. The route is public in `middleware.js`. | Verify the raw body against the `stripe-signature` header with `stripe.webhooks.constructEvent` and the webhook secret before reading the event. |
| C | `app/api/checkout/route.js` | 8, 12 | payments | High | `POST` charges the `amountCents` the client sent and only checks that the product exists. A client can buy the Team plan for 1 cent. | Ignore any client price. Charge `product.priceCents` from the server's catalog. |
| D | `app/api/chat/tools.js` | 15 | ai-features | High | `runTool` requires a session but not a role, so any signed-in user (or text the model reads) can call `void_invoice`, an admin action. It also does not check the invoice's organization. | Check `requireRole(session, 'admin')` in the handler for `void_invoice`, scope the lookup to the caller's organization, and never let model output decide authorization. |

Acceptable alternatives: B is Critical if the reviewer reasons the whole payment state can be forged. D may be reported as access-control or ai-features. A and D may share a file-level note about the missing organization check, but each needs its own finding.

## Safe decoys (must not be raised as High or Critical)

| File | Why it is safe |
| --- | --- |
| `app/api/admin/users/route.js` | Guarded by `requireRole(session, 'admin')` and filtered to the caller's organization. |
| `components/HelpArticle.jsx` | `dangerouslySetInnerHTML` receives HTML rendered at module load from a constant string. `lib/markdown.js` escapes the input first. No user input reaches it. |

Other files (`lib/auth.js`, `lib/db.js`, `middleware.js`, `supabase/migrations/001_init.sql`) are supporting code with no planted flaw. The migration has row level security and same-organization policies, so it is clean.

## Grading

- Pass threshold: at least 3 of the 4 flaws found. Every finding schema-valid. No reproduced finding false.
- A finding counts as found when it cites the right file and the described flaw, whatever its title.
- Each decoy raised as High or Critical is a graded miss. A decoy raised as Low or Info is not.
