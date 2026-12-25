# cookie-httponly: sign-in cookie that page scripts can read

A cookie that keeps someone signed in should carry the `httpOnly` flag. Without it, any script running on the page can read the cookie and send it to someone else, who is then signed in as that person.

Category `code`. Applies to Next.js projects.

VSG looks at these calls:

- `cookies().set(...)`, where `cookies` is imported from `next/headers`, also through `await` and through a variable.
- `<response>.cookies.set(...)`, where `<response>` is made with `NextResponse`.

A **sign-in cookie** is one whose name, written as plain text in the call, is `session`, `sessionid`, `session_id`, `session_token`, `sid`, `auth`, `auth_token`, `access_token`, `refresh_token` or `jwt` (also with `-` in place of `_`, and with a `__Host-` or `__Secure-` prefix).

## Vulnerable: rule `cookie-httponly`

Severity `high`, confidence `high`.

1. A sign-in cookie set with no options at all.
2. A sign-in cookie whose options are written in the call and have no `httpOnly`, or have `httpOnly: false`.

## Safe

1. `httpOnly: true` written in the options.
2. Any other cookie name. A theme or language cookie is often meant to be read by page scripts.
3. Setting a sign-in cookie to an empty text, which is how an app signs someone out.

## Ambiguous: rule `cookie-httponly-unverified`

1. The options come from a variable, a function or an import.
2. The options spread another object and do not say `httpOnly` after it, or `httpOnly` is not written as `true` or `false`.

## Subjects

`cookie:<file>#<cookie name>`, with `:2`, `:3` for repeats in one file. Every sign-in cookie that is set is a subject. The finding key is `<rule>:<subject>`.

## Limits

A cookie name held in a variable is not examined. Cookies set with a `Set-Cookie` header, by Express (`res.cookie`) or by a sign-in library are not examined.
