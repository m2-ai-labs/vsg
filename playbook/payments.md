# Payments (Stripe)

OWASP Top 10:2025: A06 Insecure Design, A01 Broken Access Control, A08 Software or Data Integrity Failures. Money flows are business logic, so scanners miss most of the flaws. The rule is simple: the server decides price, quantity, currency and entitlement. The client only asks.

## Where to look

- Checkout and billing routes: `app/api/checkout`, `app/api/billing`, server actions that call `stripe.checkout.sessions.create`, `paymentIntents.create`, `subscriptions.update`, `billingPortal.sessions.create`.
- The webhook handler (also see `webhooks-integrations.md`) and whatever it writes: orders, entitlements, credits, plan columns.
- Catalog and price data: a `products`/`prices` table or constants, and which fields the client can send.
- Entitlement checks: where the app decides "is this user on a paid plan?"

## What to check

1. **Client-trusted price or amount.** Does the handler read `amount`, `price`, `unit_amount`, `total`, `currency`, `discount` or `quantity` from the request and pass it to Stripe or store it on the order? The server must look the price up by product id (or use a Stripe Price id from a server-side allow-list).
2. **Price ids from the client.** If the client sends a Stripe `priceId`, is it checked against an allow-list? Otherwise a caller can pick a cheaper price.
3. **Quantity and totals.** Negative or zero quantities, huge quantities, fractional cents, integer overflow. Totals must be computed server-side.
4. **Entitlements come from verified payment state.** Plan or credits must be granted only from a verified webhook event or a server-side Stripe lookup, never from the success URL, a client callback or a query parameter (`?paid=true`, `session_id` without checking its status).
5. **Idempotency and replay.** Is an event handled twice safely? Duplicate `checkout.session.completed` events should not double-grant credits. Look for a processed-events table or a unique constraint on the Stripe event or session id.
6. **Ownership of billing objects.** Billing portal and subscription routes must use the caller's Stripe customer id from the server, not one sent by the client. Otherwise a user can open another customer's portal.
7. **Coupons and trials.** Is a promotion code single-use per customer where intended? Can a user start unlimited trials with new emails against one card (an observation when it is only a business choice; a finding when one person can get paid features again and again)?
8. **Refunds and cancellations.** Are they admin-only, scoped to the caller's own charges, and not triggered by model output or client input alone?
9. **Test and live separation.** A live secret key in code, a test key in production config, or webhook secrets mixed between modes (see `secrets-config.md`).
10. **Metadata used for authorization.** Metadata on the Checkout Session is set by your server, but values copied from the client into metadata and later trusted (`metadata.userId`) can be forged if the client controls them at creation.

## What safe looks like

```ts
const pack = PACKS[body.packId]                          // server-side catalog
if (!pack) return NextResponse.json({ error: 'Unknown pack' }, { status: 400 })
await stripe.checkout.sessions.create({
  mode: 'payment', customer: profile.stripe_customer_id,  // read from the database for this user
  line_items: [{ price: pack.priceId, quantity: 1 }], client_reference_id: user.id, success_url, cancel_url,
})
```

Access is granted by the verified webhook, once per event.

## What a finding looks like

```ts
const { amount, customerId } = await request.json()
await stripe.paymentIntents.create({ amount, currency: 'usd', customer: customerId })  // caller sets price and customer
```

```ts
export default async function Success({ searchParams }) {
  if ((await searchParams).paid) await admin.from('profiles').update({ plan: 'pro' }).eq('id', user.id)
}
```

**Weakness classes:** `client-trusted-value`, `replay-or-duplicate-processing`, `missing-signature-verification`, `missing-ownership-check` (another customer's billing object), `missing-role-check` (refunds), `secret-exposure`.

## Prove it

Call the real checkout handler with a tampered body and a fake Stripe client that records what it was given. Report `reproduced` if the recorded amount, price or customer is the caller's value, after a control shows the honest request reaches the fake. For entitlement flaws, call the success path without a verified payment and check whether the fake database granted anything. A payment package that is not installed may be replaced by a stand-in that does nothing clever. For webhook logic that runs after signature verification (order of events, replays, payment status), a stand-in verifier that returns your event is fine; it cannot test the signature check itself. Say what you replaced. See `README.md`, section 10.

## Severity guidance

- **Critical**: anyone can obtain paid entitlements or credits without paying (forgeable payment state), or refund arbitrary charges.
- **High**: a signed-in user can pay less than the catalog price, change currency, or use another customer's billing portal.
- **Medium**: replayable events double-grant small credits; missing allow-list on price ids where all ids are low value; negative-quantity edge cases that Stripe itself rejects.
- **Low**: trial or coupon abuse that needs effort and yields little.

## Common false positives

- A client-sent amount that the server ignores or only compares against the catalog (look for the comparison, then test it).
- Display-only totals computed in the UI.
- Stripe Checkout or Payment Links created in the dashboard with fixed prices: the client cannot alter them.
- A `priceId` sent by the client that is checked against an allow-list.
- Publishable keys (`pk_...`) in client code: they are meant to be public. Secret keys (`sk_...`, `rk_...`) are not.
