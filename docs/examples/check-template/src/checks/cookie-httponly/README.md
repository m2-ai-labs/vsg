# cookie-httponly

Finds sign-in cookies that scripts on the page can read. The full rules are in `docs/checks/cookie-httponly.md`.

## What it finds

A cookie with a sign-in name (`session`, `auth_token`, `jwt` and the like) set without `httpOnly: true`.

## Supported syntax

Next.js: `cookies().set` from `next/headers`, and `.cookies.set` on a `NextResponse`, in JavaScript and TypeScript.

## Ambiguous ("could not verify", never blocks)

Options that come from a variable, a function or an import, or that spread another object.

## Limits

A cookie name held in a variable is not examined. `Set-Cookie` headers, Express `res.cookie` and sign-in libraries are not examined.
