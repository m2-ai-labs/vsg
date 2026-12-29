# stripe-client-price: price or amount taken from the browser

When the server lets the browser say how much to charge, a customer can pay one cent for anything. The amount must come from the server: a price id from a fixed list, or a price looked up in the database.

Category `code`. Applies when the project uses Stripe.

VSG reads Next.js route handlers and Pages API handlers, server actions, edge functions, Express, Hono, Koa and Fastify registrations, SvelteKit, Nuxt, Astro, Remix, Vercel, Firebase `onRequest` and Cloudflare Worker handlers. It follows the functions they call up to 3 files deep, including packages that live in the same repository (workspaces). Test files (by the shared rule in `src/checks/_lib/test-files.mjs`) and type declarations are left out.

A value is **from the request** when it is read from the request body (`json()`, `formData()`, `text()`, `req.body`, `ctx.request.body`, `c.req.json()`, `readBody(event)`), the query string (`searchParams`, `req.query`, `c.req.query()`), route parameters, **headers**, **cookies**, or a server action's arguments.

It **stays** from the request through anything VSG does not model: `Number()`, `Number.parseInt`, `parseFloat`, `Math.*`, arithmetic, bit operations, methods such as `toFixed` or a decimal library, a total summed in a loop or a `reduce`, a variable or object changed step by step, a database write followed by reading the written field off the returned row, and a price, product or coupon **retrieved from Stripe by an id the request chose**. A test of only the type, the prefix (`startsWith('price_')`), a shape (a regular expression without a list) or a smallest or largest value does not change that. Neither does a test whose failure is only logged.

A **charge field** is `amount`, `unit_amount`, `unit_amount_decimal`, `amount_off`, `application_fee_amount` in the arguments of `stripe.paymentIntents.create|update`, `stripe.checkout.sessions.create` (inside `line_items[].price_data`), `stripe.prices.create`, `stripe.invoiceItems.create`, `stripe.charges.create`, `stripe.subscriptions.create|update`, `stripe.transfers.create` and `stripe.coupons.create`; and `price` in `line_items[]` or `items[]` of `checkout.sessions.create` and `subscriptions.create|update`.

## Vulnerable: rule `stripe-client-price`

Severity `high`, confidence `high`. One finding per Stripe call, located at the call. The title names what was found: the amount, the price id, the list of items, or the discount.

1. A charge field `amount`, `unit_amount`, `unit_amount_decimal`, `amount_off` or `application_fee_amount` whose value is from the request.
2. A `price` field whose value is from the request and is not checked against server values before the call (see Safe 2).
3. A whole `line_items` or `items` list, or a `price_data` object, taken from the request.
4. A server price lowered by a number from the request (`price - discount`, `price * (1 - percent / 100)`) with nothing that limits how far.

## Safe

1. The amount comes from a database row, a constant, a server-side map keyed by a request value (`PRICES[plan]`, `PLANS[plan].amount`), or a Stripe object retrieved by an id the server chose. It is fine for the browser to name a plan or product when the server maps that name to a price; every entry in the map must be one the customer may buy.
2. A request value compared, before the call, with values that live on the server: membership in an array or set (`ALLOWED.includes(x)`, `ALLOWED.has(x)`, also kept in a variable and then tested), equality against constants or environment values (also an amount compared with a price looked up on the server), `find`/`some`/`indexOf` on a list written in the code, a project function that answers only for such a value (`getPlan(id)` tested before the charge), a key check on a server-side map, a `switch` that assigns constants, a schema enum or a schema `refine` that does a membership test, or a project helper that does one.
3. A cart where **every** entry is checked against server values: `if (!items.every(...)) return`, `items.some(...)` refusing, a validation loop that refuses, `filter`, or a schema on each item. Only the fields checked are trusted.
4. Amounts in a webhook handler taken from the verified Stripe event.
5. An amount worked out on the server from prices read on the server, including from data loaded with `fetch` from an address whose start the server chose; the request only says which items.
6. A looked-up price times a quantity that has a lowest value, or, inside a price helper such as `computeTotal`, times a request value named `quantity`, `qty`, `count`, `seats` or `units`.

## Ambiguous: rule `stripe-client-price-unverified`

1. A charge field set from code VSG cannot read that receives request values (`const amount = computeTotal(body.items)` where `computeTotal` comes from a package or a missing file). If the function is a local one that VSG can read and it looks the price up, it is safe; if it multiplies or sums request prices, it is vulnerable.
2. A quantity from the request with no lowest value (an upper limit alone does not count), or another request number multiplied by or added to a looked-up price.
3. A whole request object spread or passed into the Stripe call, and a checked cart entry passed on whole.
4. A price or amount from the request that is tested by something VSG cannot judge: a database or helper lookup of that value followed by a test of the answer, an unresolved check function, a validator such as `c.req.valid()`, or a Stripe `prices.list` by lookup key.
5. A discount from the request that has some limit, and a currency from the request while the amount is fixed (a map keyed by that currency is safe).
6. A Stripe call that no understood handler reaches, where the price or amount depends on what is passed in (tRPC, NestJS, queue workers, Firebase `onCall`).

## Unreadable code

A code file that mentions Stripe and cannot be parsed or read, or a file too deeply nested to follow (for example one very long expression), is named in the reason and the check is `degraded`, so the run is INCOMPLETE. The other files are still judged.

## Subjects

`stripe-call:<file>#<enclosing function or METHOD>:<api path>`, with `:2`, `:3` for repeats in one function. A function passed straight to `app.post('/pay', ...)` is named `POST /pay`. Every Stripe call of the listed kinds is a subject. A call is `safe` only when VSG followed where its values come from and found them decided by the server. The finding key is `<rule>:<subject>`.

## Limits

- Stripe's Node library only (`stripe` package). Calls made with `fetch` to Stripe's REST address and Python code are not seen at all.
- Only the calls listed above. `paymentLinks.create`, `subscriptionItems.update`, `products.create` with `default_price_data` and similar are not checked.
- Coupons and promotion codes passed in `discounts` are not checked, nor are tax settings, redirect addresses, Paddle or Lemon Squeezy.
- A pay-what-you-want or donation amount with only a smallest value is reported as vulnerable.
- A value written to the database is followed only to the row the write returns. Reading it back with a separate query is not followed.
- A function reached by one handler with server values is judged by those, even if code VSG does not read also calls it.
- An upper limit on an amount never makes it safe.
