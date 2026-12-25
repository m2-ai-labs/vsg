# stripe-client-price

Finds Stripe calls where the browser decides how much the customer pays. The full rules are in `docs/checks/stripe-client-price.md`.

## What it finds

An amount, unit amount, discount, fee, price id or item list sent to Stripe that the caller of the request decides. A value from the body, query, parameters, headers or cookies stays the caller's through maths, conversions, loops and helpers until it is compared with something that lives on the server. Retrieving a Stripe price by an id from the request does not count.

## Supported syntax

JavaScript and TypeScript: Next.js route handlers and Pages API handlers, server actions, edge functions, Express, Hono, Koa and Fastify, SvelteKit, Nuxt, Astro, Remix, Vercel, Firebase `onRequest` and Cloudflare Workers. Values are followed through destructuring, maths, arrays, object building, zod schemas and project helpers up to 3 files deep, including workspace packages.

Calls checked: `paymentIntents.create|update`, `checkout.sessions.create`, `prices.create`, `invoiceItems.create`, `charges.create`, `subscriptions.create|update`, `transfers.create`, `coupons.create`.

## Ambiguous ("could not verify", never blocks)

An amount from code VSG cannot read; a quantity with no lowest value; a whole request object spread into the call; a price tested by a lookup or helper VSG cannot judge; a limited discount or a currency chosen by the browser; a Stripe call no understood handler reaches (tRPC, NestJS, workers, Firebase `onCall`).

## Degraded

A file that mentions Stripe and cannot be parsed, or one nested too deeply to follow, is named and the run is INCOMPLETE. Other files are still judged.

## Limits

Stripe's Node library only: raw calls to Stripe's address and Python are not seen. `paymentLinks`, `subscriptionItems`, product `default_price_data`, coupons in `discounts`, tax settings and redirect addresses are not checked, nor are Paddle or Lemon Squeezy. A donation amount chosen by the customer is reported, because VSG cannot tell it from a price. A database value read back with a separate query is not followed. A function that one handler calls with server values is judged by those, even if code VSG does not read also calls it.

## Files

`index.mjs` finds the Stripe calls, judges their arguments and writes findings. `values.mjs` follows values from the request.
