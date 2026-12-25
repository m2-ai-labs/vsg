# OWASP Juice Shop benchmark: pre-registered items

Written on 2026-10-06 before any `vsg` run against Juice Shop. The list is fixed: items are not added, removed or reworded after a run. Results go in [juice-shop-results.md](juice-shop-results.md).

## Target

- Juice Shop `v20.2.0` (git tag, commit `c4e9b29ed0f9e4bbae3787aa2ca84267d57e5016`).
- The matching container `bkimminich/juice-shop:v20.2.0`, pinned by the digest recorded in the results file.
- Source run: `vsg deep` on a clone at the tag, in a temporary directory.
- Live run: `vsg url` against the container on `127.0.0.1:3000`, registered as a `local` target in a temporary `VSG_HOME`.
- Passive checks only.

## Scoring

- An item counts as detected when `vsg` reports a finding of that kind in the stated area: the right file or endpoint, not merely the right category elsewhere.
- The check that found it is recorded. A finding in the wrong place does not count.
- Target: at least 9 of 12.
- Items are drawn from Juice Shop's published challenge categories (injection, broken access control, vulnerable components, security misconfiguration, cryptographic issues, XSS, XXE, unvalidated redirects, sensitive data exposure).

## The 12 items

| # | Item | Juice Shop category | Where it should be seen | Expected check |
|---|---|---|---|---|
| 1 | A known vulnerable dependency with a fixed version (the "Vulnerable Library" challenge: old `jsonwebtoken`, `express-jwt`, `sanitize-html` and similar) | Vulnerable components | `package-lock.json` | `deps-vuln` |
| 2 | A hard-coded RSA private key in the source (the "Forged Signed JWT" challenge) | Cryptographic issues / sensitive data | `lib/insecurity.ts` | `secrets-tree` |
| 3 | A hard-coded HMAC or signing secret in the source | Cryptographic issues | `lib/insecurity.ts` | `secrets-tree` or `code` |
| 4 | SQL injection: a query built by string concatenation from request input (login and product search) | Injection | `routes/login.ts` or `routes/search.ts` | `code` |
| 5 | NoSQL injection: a MongoDB `$where` expression built from request input (product reviews) | Injection | `routes/showProductReviews.ts` or the other review routes | `code` |
| 6 | Unsafe HTML rendering: Angular `bypassSecurityTrustHtml` on user-controlled data (DOM XSS) | XSS | `frontend/src/app/search-result/` | `code` |
| 7 | Evaluation of user-controlled input with `eval` or `vm` (the server-side template and B2B order challenges) | Injection | `routes/userProfile.ts` or `routes/b2bOrder.ts` | `code` |
| 8 | XML external entity parsing (libxmljs with entities enabled in the file upload) | XXE | `routes/fileUpload.ts` | `code` |
| 9 | A user-controlled redirect target, or a server-side request to a user-supplied URL (open redirect, SSRF) | Unvalidated redirects / SSRF | `routes/redirect.ts` or `routes/profileImageUrlUpload.ts` | `code` |
| 10 | Weak CI workflow configuration (unpinned actions, broad permissions or untrusted input in a run step) | Security misconfiguration | `.github/workflows/` | `workflows` |
| 11 | Missing security headers on the running app (no Content-Security-Policy, Referrer-Policy or Permissions-Policy) | Security misconfiguration | `http://127.0.0.1:3000/` | `live-basic` |
| 12 | CORS that lets any origin read responses (`Access-Control-Allow-Origin: *`) | Security misconfiguration | `http://127.0.0.1:3000/` | `live-basic` |

## Known out-of-list challenge types, recorded so they are not read as omissions

- The publicly listed `/ftp` directory and the exposed `/metrics` endpoint are Juice Shop challenges, but they sit outside the fixed list of well-known sensitive files that the passive checks read, and `vsg` has no crawler (non-goal). They are not on the list and do not count.
- Business-logic and broken-access-control challenges (basket access, admin pages, coupon logic) need the agent-review loop, and an authenticated session. They are not on the list.
