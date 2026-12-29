# Webhooks and third-party integrations

OWASP Top 10:2025: A08 Software or Data Integrity Failures, A07 Authentication Failures, A01 Broken Access Control. A webhook URL is a public endpoint that anyone can post to. The only thing that makes a request trustworthy is a verified signature (or an equivalent secret) over the exact bytes received.

## Where to look

- Routes named `webhook`, `webhooks`, `callback`, `hooks`, `stripe`, `clerk`, `supabase` database webhooks, GitHub or Slack apps, email providers, `app/api/**/route.ts` that read a provider header (`stripe-signature`, `x-hub-signature-256`, `svix-id`, `x-slack-signature`).
- Cron and queue routes (`/api/cron/*`, Vercel cron, Supabase scheduled functions) and OAuth callback routes.
- Outbound calls to third parties and the credentials they use.
- `middleware.ts` rules that make webhook paths public: that is correct, so the handler itself must authenticate.

## What to check

1. **Signature verification exists and runs first.** The handler must verify the provider's signature against the raw request body (`await request.text()`, not a parsed-then-reserialized JSON) using the signing secret, and reject on failure, before reading or acting on the event. For Stripe that is `stripe.webhooks.constructEvent` with the `stripe-signature` header. A handler that reads `request.json()` and acts on it is forgeable.
2. **Verification is not decorative.** Look for code that reads the header but never uses it, catches the verification error and continues, or compares signatures with `==` on a value the caller controls.
3. **Replay protection.** Is there a timestamp tolerance (the provider libraries default to five minutes for Stripe), and idempotent handling by event id so a replay cannot repeat a side effect?
4. **Secrets per endpoint and per mode.** The signing secret comes from the environment, differs between test and live, and is not logged.
5. **Cron and internal routes.** Are they protected by a shared secret (`Authorization: Bearer $CRON_SECRET`) or the platform's cron header check, with a constant-time comparison? A public `/api/cron/cleanup` that deletes data is a finding.
6. **What the handler does with the payload.** Even a verified event should be treated as input: look up records by id and check ownership, do not trust fields like `customer_email` to pick which account to upgrade without matching the stored Stripe customer id.
7. **OAuth callbacks.** `state` is generated per session, stored server-side and compared; redirect targets are allow-listed (see `input-handling.md`); tokens are stored server-side and scoped minimally.
8. **Outbound requests to user-supplied URLs** (webhook delivery to customers): block private and metadata addresses, set timeouts, and never forward internal credentials (SSRF; see `input-handling.md`).
9. **Error responses.** Returning detailed errors or stack traces to the caller helps an attacker; return 400 with a short message.

## What safe looks like

```ts
const body = await request.text()
let event: Stripe.Event
try {
  event = stripe.webhooks.constructEvent(body, request.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!)
} catch { return new Response('bad signature', { status: 400 }) }
const { error } = await admin.from('processed_events').insert({ id: event.id })   // unique primary key
if (error?.code === '23505') return new Response('duplicate', { status: 200 })
if (error) return new Response('retry', { status: 500 })
// then find the account by the stored Stripe customer id
```

Check what happens when the work fails after the event id is recorded: if the retry is then skipped, a payment can be lost.

## What a finding looks like

```ts
const event = await request.json()                          // nothing is verified
if (event.type === 'checkout.session.completed') {
  await admin.from('profiles').update({ plan: 'pro' }).eq('id', event.data.object.metadata.userId)
}
```

VSG's own `stripe-webhook` check reports many missing-signature cases. When it has, point the disposition at its `VSG-...` id and write only the other problems.

**Weakness classes:** `missing-signature-verification`, `replay-or-duplicate-processing`, `client-trusted-value` (account chosen from client-settable metadata), `missing-authentication` (open cron or internal route), `server-side-request-forgery`, `open-redirect`.

## Prove it

Post a forged or unsigned event to the real handler with a fake database and report `reproduced` only if state changed. For replays, deliver one validly signed event twice (generate a test secret at run time) and report `reproduced` if the effect happened twice. Follow the one rule for fakes in `README.md`, section 10. A claim about signature checking itself cannot be tested with a fake verifier: if the signing library cannot be loaded, use `{ "type": "none" }` for that claim. Logic that runs after verification (order of events, replays, payment status) can be tested with a stand-in verifier that returns the event you give it; say so in the finding. See `README.md`, section 10.

## Severity guidance

- **Critical**: an unauthenticated request can forge payment, account-upgrade or deletion events, or trigger destructive cron work.
- **High**: signature present but bypassable (for example verified only for some event types), or replays repeat a financial side effect.
- **Medium**: no replay tolerance where the handler is idempotent anyway; webhook secret shared across test and live.
- Missing rate limiting where each call costs money or reaches other people: **High** when any account can do it without a limit and the owner pays an outside service, **Medium** when it only repeats the app's own fixed message.
- **Observation, not a finding**: verbose errors that give away nothing usable.

## Common false positives

- A webhook that only logs or enqueues a harmless notification and changes no state.
- Signature verification done in a shared middleware or wrapper (`withStripeVerification`). Read it and confirm it covers the route.
- Provider IP allow-listing as an extra layer: fine, but it does not replace a signature.
- Public routes that are meant to be public (health, status, unsubscribe links with a signed token).
