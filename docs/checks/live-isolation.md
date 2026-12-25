# live-isolation: one account reading another account's data

An address that returns a record without checking who is asking lets any customer, or any visitor, read other customers' data.

Category `live`. Runs only with `--active` and two test accounts from the environment, on a registered and proven site. The full rules are in `docs/live-contract.md`, sections 3 and 5.

## Procedure

1. When `vsg.live.json` has a `sessionCheck` address, VSG asks for it as account A, account B and a visitor (no sign-in). Both accounts must get a 2xx answer (success) and the visitor must not.
2. When it names an `own` address for account B, VSG asks whether B can read its own data there.
3. Each listed address is asked for as A, then as a visitor, then as B. One made-up address is asked for as B, to recognize a page that is the same for everything.
4. The `sessionCheck` and `own` addresses are asked again after 5 refusals of account B in a row, and at the end.

## Vulnerable

Account A's answer holds distinctive data, and another answer (a visitor's included, even if identical), whatever its status or format, holds at least two of A's distinctive values, one of which names A, or is the same bytes as an answer that names A (see the contract for the exact rule).

- `live-cross-account-read`, severity `high`: account B received it.
- `live-anonymous-read`, severity `critical`: a visitor received it.

## Safe

None of A's values in an answer that refuses, redirects, is empty or holds other content. For account B, only when it has read its own address.

## Could not verify: rule `live-isolation-unverified`

A's own request failed; A's answer holds nothing that identifies A; exactly one value found; a busy site; an answer over 1 MiB; no proof that B can read anything; a sign-in that stopped working. One such address makes the run INCOMPLETE. A builder who checked it by hand can record that in `vsg.accept.json`.

## Limits

Only listed addresses and only reads. Data changed on the way (masked, rounded, inside an image or PDF, or encoded other than as base64 or URL text) is not recognized. Subject: `live-resource:GET <path>` without the query string; hidden values are `[hidden-k…]` marks.
