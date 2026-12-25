# live-isolation

Asks whether account B, or a visitor with no sign-in, gets account A's record from an address that belongs to A. Rules are in `docs/live-contract.md`, section 5; how to run it is in `docs/live.md`.

- Runs only with `--active` and test accounts. Sends GET only, through `session.active`; it never sees a response body.
- Vulnerable: account B's or a visitor's answer, whatever its status or format, holds at least two of account A's distinctive values, one of which names A (an email, phone number, id, name, street address or sentence, never a date, amount, state or code), or is byte for byte an answer of A's that holds two or more values, one of which names A (`live-cross-account-read`, `live-anonymous-read`).
- A redirect on the site is followed (GET, same sign-in, at most 5 hops, each counted and paced) and the final answer is judged; what the redirects carried is searched too. Another origin, a loop, a sixth hop or an address that looks like it changes something (its query included, sign-in pages too) is not followed: "could not verify". Only a listed sign-in service (or a host in `signInHosts`) counts as a refusal.
- Safe: none of A's values in a refusal, a final answer reached by redirect, an empty answer or other content. For account B only once it has read its "own" address.
- B's "own" address is read record by record (list elements, rows, repeated blocks). A record with A's id or email and one more of A's values, or every value of one of A's records, is a leak at that address, and that answer removes no values. So is an "own" address a visitor can read with A's or B's records in it.
- A retest says "Fixed" only when A's own record was read at that address in the same run.
- When B's own answer holds A's id or email on its own, the accounts share data: an address that would leak only through shared values is "could not verify".
- Could not verify (`live-isolation-unverified`): A's answer is not shown to be A's own, one value only, a busy site, or a sign-in that stopped working. One such address makes the run INCOMPLETE, unless recorded as checked by hand in `vsg.accept.json`.
- Limits: only the listed addresses; reads only; data changed on the way (masked, rounded, in an image or PDF, or encoded other than as base64 or URL text) is not recognized.
- Subject: `live-resource:GET <path>` without the query string; hidden values are `[hidden-k…]` marks.
